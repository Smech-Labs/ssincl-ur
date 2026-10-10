//! Unsandboxed Online execution: fixed environment, no stdin, captured output, timeout.

use std::io::Read;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::tail::Tail;

const POLL_INTERVAL: Duration = Duration::from_millis(5);

/// How long output may keep draining after the child is reaped: a helper it
/// left running (`trust` under ca-trust) can hold the pipes open for good.
const DRAIN_GRACE: Duration = Duration::from_secs(1);

/// Fixed, not inherited, so a cache never depends on the operator's locale;
/// PATH because triggers exec helpers (`ca-trust` runs `trust`).
const ENV: &[(&str, &str)] = &[
    ("PATH", "/usr/sbin:/usr/bin"),
    ("HOME", "/"),
    ("LC_ALL", "C"),
];

pub(crate) fn run(
    program: &Path,
    args: &[String],
    cwd: &Path,
    timeout: Duration,
) -> std::io::Result<(pkg_sandbox::ExitStatus, Vec<u8>, Vec<u8>)> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(cwd)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    for (k, v) in ENV {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn()?;
    let out = child.stdout.take().map(drain);
    let err = child.stderr.take().map(drain);

    let start = Instant::now();
    let mut timed_out = false;
    let status = loop {
        let polled = match child.try_wait() {
            Ok(p) => p,
            Err(e) => {
                kill_group(&child);
                let _ = child.wait();
                return Err(e);
            }
        };
        if let Some(s) = polled {
            break s;
        }
        if start.elapsed() >= timeout {
            kill_group(&child);
            timed_out = true;
            break child.wait()?;
        }
        std::thread::sleep(POLL_INTERVAL);
    };

    let deadline = Instant::now() + DRAIN_GRACE;
    Ok((
        pkg_sandbox::ExitStatus {
            code: status.code(),
            signal: status.signal(),
            timed_out,
        },
        collect(out, deadline),
        collect(err, deadline),
    ))
}

/// The child leads its own group, so this reaches it and what it forked but
/// never `pkg`; a unit it asked PID 1 to start is not in the group. Called
/// before the child is reaped, while its pid still names the group.
#[allow(unsafe_code)]
fn kill_group(child: &std::process::Child) {
    let Ok(pgid) = libc::pid_t::try_from(child.id()) else {
        return;
    };
    // SAFETY: kill(2) takes plain integers; a negative pid names a group.
    unsafe { libc::kill(-pgid, libc::SIGKILL) };
}

type Drain = (Tail, JoinHandle<()>);

/// Read in chunks into a shared tail, so whatever arrived is still there
/// to take when a drain is abandoned at the deadline.
fn drain<R: Read + Send + 'static>(mut r: R) -> Drain {
    let buf = Tail::default();
    let sink = buf.clone();
    let handle = std::thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        while let Ok(n @ 1..) = r.read(&mut chunk) {
            sink.push(&chunk[..n]);
        }
    });
    (buf, handle)
}

fn collect(d: Option<Drain>, deadline: Instant) -> Vec<u8> {
    let Some((buf, handle)) = d else {
        return Vec::new();
    };
    while !handle.is_finished() && Instant::now() < deadline {
        std::thread::sleep(POLL_INTERVAL);
    }
    buf.take()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn sh(script: &str, timeout: Duration) -> (pkg_sandbox::ExitStatus, Vec<u8>, Vec<u8>) {
        run(
            &PathBuf::from("/bin/sh"),
            &["-c".to_string(), script.to_string()],
            Path::new("/"),
            timeout,
        )
        .unwrap()
    }

    #[test]
    fn captures_both_streams_and_a_zero_exit() {
        let (st, out, err) = sh("printf O; printf E 1>&2", Duration::from_secs(10));
        assert_eq!(st.code, Some(0));
        assert!(!st.timed_out);
        assert_eq!(out, b"O");
        assert_eq!(err, b"E");
    }

    // `exec yes` captured 5 GiB in 2 s before the cap.
    #[test]
    fn output_is_capped_to_its_tail() {
        let (st, out, err) = sh(
            "yes out & yes err 1>&2 & sleep 30",
            Duration::from_millis(500),
        );
        assert!(st.timed_out);
        assert!(out.len() <= crate::tail::OUTPUT_CAP && out.ends_with(b"out\n"), "{}", out.len());
        assert!(err.len() <= crate::tail::OUTPUT_CAP && err.ends_with(b"err\n"), "{}", err.len());
    }

    #[test]
    fn nonzero_exit_is_reported() {
        let (st, _, _) = sh("exit 42", Duration::from_secs(10));
        assert_eq!(st.code, Some(42));
    }

    #[test]
    fn a_signalled_child_reports_its_signal_not_a_code() {
        let (st, _, _) = sh("kill -TERM $$", Duration::from_secs(10));
        assert_eq!(st.code, None);
        assert_eq!(st.signal, Some(15));
        assert!(!st.timed_out, "a self-signalled child is not a timeout");
    }

    #[test]
    fn timeout_kills_the_child_promptly() {
        let started = Instant::now();
        let (st, _, _) = sh("sleep 30", Duration::from_millis(200));
        assert!(st.timed_out);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "child not killed promptly: {:?}",
            started.elapsed()
        );
    }

    // A background helper inherits the pipes and keeps them open after the
    // child is gone; read_to_end then waited for the helper, not the child.
    #[test]
    fn a_helper_holding_the_pipes_does_not_outlive_the_timeout() {
        let started = Instant::now();
        let (st, _, _) = sh("sleep 5 & sleep 5", Duration::from_millis(200));
        assert!(st.timed_out);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "blocked on the helper: {:?}",
            started.elapsed()
        );
    }

    fn gone(pid: &str) -> bool {
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return true;
        };
        stat.rsplit(')').next().is_some_and(|r| r.trim_start().starts_with('Z'))
    }

    // A timed-out trigger's helpers kept writing after pkg moved on.
    #[test]
    fn a_timeout_kills_the_helpers_the_trigger_forked() {
        let (st, out, _) = sh("sleep 30 & echo $!; sleep 30", Duration::from_millis(300));
        assert!(st.timed_out);
        let pid = String::from_utf8(out).unwrap().trim().to_string();
        assert!(!pid.is_empty(), "helper pid not reported");
        let until = Instant::now() + Duration::from_secs(5);
        while !gone(&pid) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(gone(&pid), "helper {pid} survived the timeout");
    }

    // The trigger's group is its own: the test process is not in it.
    #[test]
    fn the_trigger_leads_a_new_process_group() {
        let (_, out, _) = sh("ps -o pgid= -p $$", Duration::from_secs(10));
        let pgid: i32 = String::from_utf8(out).unwrap().trim().parse().unwrap();
        #[allow(unsafe_code)]
        // SAFETY: getpgrp(2) takes no arguments.
        let ours = unsafe { libc::getpgrp() };
        assert_ne!(pgid, ours);
    }

    #[test]
    fn a_daemonized_helper_does_not_hold_up_a_clean_exit() {
        let started = Instant::now();
        let (st, out, _) = sh("sleep 5 & echo done", Duration::from_secs(10));
        assert_eq!(st.code, Some(0));
        assert_eq!(out, b"done\n", "output written before exit is kept");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "blocked on the helper: {:?}",
            started.elapsed()
        );
    }

    // The grace is a wait, not a cutoff: output that lands after the child
    // exits but inside it is kept.
    #[test]
    fn output_arriving_within_the_grace_is_kept() {
        let (st, out, _) = sh("(sleep 0.3; echo late) & exit 0", Duration::from_secs(10));
        assert_eq!(st.code, Some(0));
        assert_eq!(out, b"late\n");
    }

    #[test]
    fn output_larger_than_a_pipe_buffer_does_not_deadlock() {
        let (st, out, _) = sh("exec /usr/bin/yes hello | head -c 200000", Duration::from_secs(30));
        assert_eq!(st.code, Some(0));
        assert_eq!(out.len(), 200_000);
    }

    #[test]
    fn the_environment_is_fixed_not_inherited() {
        // CARGO is set in the parent by the test harness; it must not
        // reach the child, whose whole environment is the ENV table.
        assert!(std::env::var_os("CARGO").is_some(), "expected a cargo-run test");
        let (_, out, _) = sh(
            "echo \"${CARGO:-unset}:$LC_ALL:$PATH:$HOME\"",
            Duration::from_secs(10),
        );
        assert_eq!(
            String::from_utf8_lossy(&out).trim(),
            "unset:C:/usr/sbin:/usr/bin:/",
        );
    }

    #[test]
    fn a_missing_program_is_an_io_error_not_a_verdict() {
        let e = run(
            &PathBuf::from("/no/such/trigger/binary"),
            &[],
            Path::new("/"),
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
    }
}
