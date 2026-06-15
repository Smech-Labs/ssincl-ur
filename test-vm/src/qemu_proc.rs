//! qemu-system process supervision + connect-with-retry for QMP.
//!
//! Spawn returns as soon as the child is forked, but qemu has to
//! bind its QMP unix socket before we can connect -- the retry
//! loop absorbs that race. `wait_for_qmp` also calls `try_wait` on
//! every iteration so a misconfigured qemu that exits immediately
//! fails fast instead of running out the timeout.

use std::io::ErrorKind;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::qemu::QemuLaunch;

pub(crate) struct QemuProcess {
    child: Child,
    qmp_socket: PathBuf,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ConnectPolicy {
    pub(crate) timeout: Duration,
    pub(crate) sleep: Duration,
}

impl ConnectPolicy {
    pub(crate) const fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            sleep: Duration::from_millis(50),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ProcError {
    #[error("failed to spawn {binary}: {source}")]
    Spawn {
        binary: String,
        #[source]
        source: std::io::Error,
    },

    #[error("qemu exited before QMP came up (exit code {code:?})")]
    EarlyExit { code: Option<i32> },

    #[error("QMP socket {socket} not connectable within {timeout_ms} ms")]
    QmpTimeout { socket: PathBuf, timeout_ms: u128 },

    #[error("io error connecting to {socket}: {source}")]
    Io {
        socket: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

impl QemuProcess {
    pub(crate) fn spawn(launch: &QemuLaunch) -> Result<Self, ProcError> {
        let child =
            spawn_command(launch.binary(), launch.argv()).map_err(|source| ProcError::Spawn {
                binary: launch.binary().to_string(),
                source,
            })?;
        Ok(Self {
            child,
            qmp_socket: launch.qmp_socket.clone(),
        })
    }

    /// Block until the QMP socket is connectable, `policy.timeout`
    /// elapses, or qemu exits early -- whichever happens first.
    pub(crate) fn wait_for_qmp(
        &mut self,
        policy: ConnectPolicy,
    ) -> Result<UnixStream, ProcError> {
        let Self { child, qmp_socket } = self;
        connect_with_retry_until(qmp_socket, policy, || {
            if let Ok(Some(status)) = child.try_wait() {
                Some(ProcError::EarlyExit {
                    code: status.code(),
                })
            } else {
                None
            }
        })
    }

    pub(crate) fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        self.child.wait()
    }
}

impl Drop for QemuProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Retry-loop core, shared by `QemuProcess::wait_for_qmp` (which
/// passes a `try_wait`-based abort closure to bail on early child
/// exit) and `connect_with_retry` (which passes a no-op so the
/// pure timing / error-mapping logic can be unit-tested without
/// a Child).
pub(crate) fn connect_with_retry_until<F>(
    socket: &Path,
    policy: ConnectPolicy,
    mut should_abort: F,
) -> Result<UnixStream, ProcError>
where
    F: FnMut() -> Option<ProcError>,
{
    let deadline = Instant::now() + policy.timeout;
    loop {
        if let Some(e) = should_abort() {
            return Err(e);
        }
        match UnixStream::connect(socket) {
            Ok(s) => return Ok(s),
            Err(e) if is_not_ready(&e) => {
                if Instant::now() >= deadline {
                    return Err(ProcError::QmpTimeout {
                        socket: socket.to_path_buf(),
                        timeout_ms: policy.timeout.as_millis(),
                    });
                }
                std::thread::sleep(policy.sleep);
            }
            Err(source) => {
                return Err(ProcError::Io {
                    socket: socket.to_path_buf(),
                    source,
                });
            }
        }
    }
}

fn is_not_ready(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused)
}

fn spawn_command<I, S>(binary: &str, args: I) -> std::io::Result<Child>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    Command::new(binary)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::thread;

    fn fast_policy(timeout_ms: u64) -> ConnectPolicy {
        ConnectPolicy {
            timeout: Duration::from_millis(timeout_ms),
            sleep: Duration::from_millis(2),
        }
    }

    #[test]
    fn connects_when_socket_exists_at_start() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("qmp.sock");
        let _listener = UnixListener::bind(&socket).unwrap();

        let stream = connect_with_retry_until(&socket, fast_policy(500), || None).unwrap();
        assert!(stream.peer_addr().is_ok());
    }

    #[test]
    fn connects_when_socket_appears_after_a_delay() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("qmp.sock");
        let socket_clone = socket.clone();

        let handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            UnixListener::bind(&socket_clone).unwrap()
        });

        let stream = connect_with_retry_until(&socket, fast_policy(2000), || None).unwrap();
        let _listener = handle.join().unwrap();
        assert!(stream.peer_addr().is_ok());
    }

    #[test]
    fn times_out_when_socket_never_appears() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("never");

        let start = Instant::now();
        let err = connect_with_retry_until(&socket, fast_policy(80), || None).unwrap_err();
        let elapsed = start.elapsed();
        match err {
            ProcError::QmpTimeout { socket: s, timeout_ms } => {
                assert_eq!(s, socket);
                assert_eq!(timeout_ms, 80);
            }
            other => panic!("expected timeout, got {other:?}"),
        }
        assert!(elapsed >= Duration::from_millis(80));
        assert!(
            elapsed < Duration::from_millis(500),
            "timeout overran the budget"
        );
    }

    #[test]
    fn abort_callback_short_circuits_the_retry_loop() {
        // Simulates the early-exit path: should_abort returns Some
        // on the first iteration, so no UnixStream::connect attempt
        // is made and no time is spent waiting on the deadline.
        let socket = PathBuf::from("/definitely/not/here");
        let start = Instant::now();
        let err = connect_with_retry_until(&socket, fast_policy(5000), || {
            Some(ProcError::EarlyExit { code: Some(1) })
        })
        .unwrap_err();
        assert!(matches!(err, ProcError::EarlyExit { code: Some(1) }));
        assert!(
            start.elapsed() < Duration::from_millis(100),
            "abort_callback should short-circuit before any sleep"
        );
    }

    #[test]
    fn spawn_command_returns_a_live_child() {
        let mut child = spawn_command("/bin/true", std::iter::empty::<&str>()).unwrap();
        let status = child.wait().unwrap();
        assert!(status.success());
    }

    #[test]
    fn drop_reaps_a_long_running_child() {
        // QemuProcess wraps an arbitrary child for this test; the
        // path is fake and never connected to. The point is to
        // prove Drop terminates the child instead of letting it
        // outlive the harness.
        let child = Command::new("/bin/sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let proc = QemuProcess {
            child,
            qmp_socket: PathBuf::from("/nonexistent"),
        };

        let start = Instant::now();
        drop(proc);
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "Drop hung waiting for the sleep child"
        );
    }

    #[test]
    fn is_not_ready_classifies_error_kinds() {
        use std::io::Error as IoErr;
        assert!(is_not_ready(&IoErr::from(ErrorKind::NotFound)));
        assert!(is_not_ready(&IoErr::from(ErrorKind::ConnectionRefused)));
        assert!(!is_not_ready(&IoErr::from(ErrorKind::PermissionDenied)));
    }

    #[test]
    fn wait_reports_the_child_exit_code() {
        let child = Command::new("/bin/sh")
            .args(["-c", "exit 7"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut proc = QemuProcess {
            child,
            qmp_socket: PathBuf::from("/nonexistent"),
        };
        let status = proc.wait().unwrap();
        assert_eq!(status.code(), Some(7));
    }

    #[test]
    fn drop_actually_kills_and_reaps_the_child() {
        let child = Command::new("/bin/sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let proc = QemuProcess {
            child,
            qmp_socket: PathBuf::from("/nonexistent"),
        };
        drop(proc);
        // A real Drop (kill + wait) reaps the child, so its pid leaves
        // /proc; a no-op Drop leaves the sleep child running.
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "child pid {pid} still present after drop"
        );
    }

    #[test]
    fn non_retryable_connect_error_returns_io_immediately() {
        // A socket path whose parent is a regular file yields ENOTDIR,
        // which is not a "not ready" kind: the loop must return Io at
        // once instead of retrying to the deadline.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("not-a-dir");
        std::fs::write(&file, b"x").unwrap();
        let socket = file.join("qmp.sock");

        let start = Instant::now();
        let err = connect_with_retry_until(&socket, fast_policy(5000), || None).unwrap_err();
        assert!(matches!(err, ProcError::Io { .. }), "got {err:?}");
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "non-retryable error should not spin to the deadline"
        );
    }
}
