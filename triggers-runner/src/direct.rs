//! Unsandboxed execution for Online mode.
//!
//! On a live system a trigger is a trusted, system-owned command that the
//! caller (already root, mid-transaction) wants to actually take effect --
//! see the Sandbox section of `docs/design/triggers.md` for why the
//! userns/landlock/seccomp path is a composition-time tool rather than a
//! universal one. What survives here is the non-security half of the
//! sandbox's discipline: a fixed minimal environment, no stdin, captured
//! output, and a hard timeout.
//!
//! Output is drained by two threads for the same reason `pkg_sandbox`
//! does it: a child writing more than a pipe buffer (~64 KiB) would block
//! forever against a parent that only reads after `wait`.

use std::io::Read;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const POLL_INTERVAL: Duration = Duration::from_millis(5);

/// How long output may keep draining after the child is reaped. A helper
/// the trigger left running (`trust` under ca-trust) can hold the pipes open
/// indefinitely; it is not ours to kill, so it is not ours to wait for.
const DRAIN_GRACE: Duration = Duration::from_secs(1);

/// The environment a trigger sees. Deliberately fixed rather than
/// inherited: a cache regeneration must not depend on the operator's
/// locale or PATH. `PATH` is set because triggers exec helpers rather
/// than doing the whole job themselves (`ca-trust generate` shells out
/// to `trust` for the p11-kit extracts); `LC_ALL=C` keeps tool
/// diagnostics stable in logs.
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
        .stderr(Stdio::piped());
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
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        };
        if let Some(s) = polled {
            break s;
        }
        if start.elapsed() >= timeout {
            // Only the child itself, not its process group: without the
            // sandbox's PID namespace there is no group to reap safely,
            // and killing one would reach processes we did not start.
            let _ = child.kill();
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

type Drain = (Arc<Mutex<Vec<u8>>>, JoinHandle<()>);

/// Read in chunks into a shared buffer, so whatever arrived is still there
/// to take when a drain is abandoned at the deadline.
fn drain<R: Read + Send + 'static>(mut r: R) -> Drain {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&buf);
    let handle = std::thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        while let Ok(n @ 1..) = r.read(&mut chunk) {
            if let Ok(mut b) = sink.lock() {
                b.extend_from_slice(&chunk[..n]);
            }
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
    buf.lock().map(|mut b| std::mem::take(&mut *b)).unwrap_or_default()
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
