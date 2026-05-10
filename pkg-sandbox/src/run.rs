//! Sandbox launcher.
//!
//! Inside the child via `pre_exec`: `unshare(CLONE_NEWUSER)`, write
//! `/proc/self/setgroups` (deny), `/proc/self/uid_map` and
//! `/proc/self/gid_map` for the requested mapping; `unshare(CLONE_NEWNET)`
//! when `NetMode::None` or `NetMode::Loopback` (the latter additionally
//! brings lo UP via netlink); apply landlock fs rules; install the seccomp
//! filter. The child then `exec`s the target. The parent polls `try_wait`
//! against the spec's timeout and `SIGKILL`s the child if it overruns.
//!
//! Seccomp is applied *after* landlock because landlock setup needs the
//! `landlock_*` syscalls (which we may or may not have in the allowlist)
//! and is itself a kernel security feature: once landlock is on, the
//! seccomp filter cannot weaken what landlock already locked down.
//!
//! stdin is wired to /dev/null; stdout and stderr are piped and drained
//! into `Vec<u8>` by per-pipe reader threads. Concurrent drainers are
//! required: pipe buffers are bounded (~64 KiB on Linux), so a child that
//! writes more than that and a parent that only reads at the end would
//! deadlock against the try_wait loop.
//!
//! Multi-range uid/gid maps require `newuidmap`/`newgidmap` setuid helpers
//! (or CAP_SETUID), which is out of scope for this slice. We accept only
//! single-range maps and reject the rest with a typed error -- the spec
//! validation accepts them, but the launcher refuses to act on them.
//!
//! `pre_exec` runs after `fork` in async-signal-safe context: no
//! allocations, no locks. We keep all formatting in the parent and pass
//! pre-built `String`s into the closure; inside the closure we only call
//! libc syscalls and read from already-allocated buffers.

#![allow(unsafe_code)]

use std::io::Read;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::PathBuf;
use std::process::{Command as StdCommand, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::{Error, IdRange, NetMode, SandboxSpec, landlock_apply, netns_loopback, seccomp_apply};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub program: PathBuf,
    pub args: Vec<String>,
}

impl Command {
    pub fn new(program: impl Into<PathBuf>) -> Command {
        Command {
            program: program.into(),
            args: Vec::new(),
        }
    }

    pub fn arg(mut self, arg: impl Into<String>) -> Command {
        self.args.push(arg.into());
        self
    }

    pub fn args<I, S>(mut self, args: I) -> Command
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for a in args {
            self.args.push(a.into());
        }
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitStatus {
    pub code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
}

impl ExitStatus {
    pub fn success(&self) -> bool {
        self.code == Some(0) && !self.timed_out
    }
}

/// Result of a sandboxed launch: process status plus captured output.
///
/// stdout/stderr are captured as raw bytes (no UTF-8 assumption); callers
/// such as `triggers-runner` log them verbatim or hand them to a structured
/// log sink. stdin is wired to /dev/null and is not represented here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Output {
    pub fn success(&self) -> bool {
        self.status.success()
    }
}

pub fn spawn_command(spec: SandboxSpec, cmd: Command) -> Result<Output, Error> {
    spec.validate()?;
    if spec.uid_map.uid_ranges.len() > 1 || spec.uid_map.gid_ranges.len() > 1 {
        return Err(Error::MultiRangeMapUnsupported);
    }

    let uid_map_bytes = format_idmap(&spec.uid_map.uid_ranges).into_bytes();
    let gid_map_bytes = format_idmap(&spec.uid_map.gid_ranges).into_bytes();
    let fs_allow = spec.fs_allow.clone();
    let net_mode = spec.net;
    let seccomp_bpf = seccomp_apply::compile(&spec.syscall_allow)?;

    let mut std_cmd = StdCommand::new(&cmd.program);
    std_cmd.args(&cmd.args);
    std_cmd.current_dir(&spec.working_dir);
    std_cmd.env_clear();
    for (k, v) in &spec.env {
        std_cmd.env(k, v);
    }
    std_cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    unsafe {
        std_cmd.pre_exec(move || {
            setup_namespaces(&uid_map_bytes, &gid_map_bytes, net_mode)?;
            landlock_apply::apply(&fs_allow)?;
            seccomp_apply::apply(&seccomp_bpf)?;
            Ok(())
        });
    }

    let mut child = std_cmd.spawn().map_err(Error::Spawn)?;

    // Drain stdout and stderr in dedicated threads. If the child writes
    // more than the pipe buffer (~64 KiB on Linux) and we only read at the
    // end, the child blocks on write -- which would deadlock against our
    // try_wait loop. Concurrent drainers prevent that and also let us
    // capture whatever bytes the child managed to emit before SIGKILL.
    let stdout_thread = child.stdout.take().map(spawn_drainer);
    let stderr_thread = child.stderr.take().map(spawn_drainer);

    let start = Instant::now();
    let (status, timed_out) = loop {
        if let Some(status) = child.try_wait().map_err(Error::Wait)? {
            break (status, false);
        }
        if start.elapsed() >= spec.timeout {
            // SIGKILL is a best-effort safety net. The child is still in
            // our process tree (no successful wait yet), so the pid is
            // ours to signal -- no PID-reuse race here.
            unsafe {
                libc::kill(child.id() as libc::pid_t, libc::SIGKILL);
            }
            let status = child.wait().map_err(Error::Wait)?;
            break (status, true);
        }
        thread::sleep(Duration::from_millis(20));
    };

    let stdout = join_drainer(stdout_thread);
    let stderr = join_drainer(stderr_thread);

    Ok(Output {
        status: ExitStatus {
            code: status.code(),
            signal: status.signal(),
            timed_out,
        },
        stdout,
        stderr,
    })
}

fn spawn_drainer<R: Read + Send + 'static>(mut reader: R) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        // Errors here mean the pipe was severed mid-read; whatever bytes
        // we got are still meaningful, so return what we have.
        let _ = reader.read_to_end(&mut buf);
        buf
    })
}

fn join_drainer(handle: Option<thread::JoinHandle<Vec<u8>>>) -> Vec<u8> {
    handle.and_then(|h| h.join().ok()).unwrap_or_default()
}

fn format_idmap(ranges: &[IdRange]) -> String {
    let mut s = String::new();
    for r in ranges {
        use std::fmt::Write;
        let _ = writeln!(s, "{} {} {}", r.inside, r.outside, r.count);
    }
    s
}

/// Runs in the child after fork, before exec. Async-signal-safe context:
/// no allocations, only libc syscalls and reads from pre-allocated bytes.
fn setup_namespaces(
    uid_map: &[u8],
    gid_map: &[u8],
    net: NetMode,
) -> std::io::Result<()> {
    unsafe {
        if libc::unshare(libc::CLONE_NEWUSER) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // setgroups must be denied before writing gid_map for an
        // unprivileged userns. The kernel enforces this ordering.
        write_proc_file(b"/proc/self/setgroups\0", b"deny")?;
        if !uid_map.is_empty() {
            write_proc_file(b"/proc/self/uid_map\0", uid_map)?;
        }
        if !gid_map.is_empty() {
            write_proc_file(b"/proc/self/gid_map\0", gid_map)?;
        }
        // Network namespace. CLONE_NEWNET requires CAP_SYS_ADMIN, which
        // we now have inside the userns we just entered. NetMode::None
        // and NetMode::Loopback both get their own netns; Loopback then
        // brings lo UP via netlink so 127.0.0.1 is reachable while the
        // host network stays isolated.
        if matches!(net, NetMode::None | NetMode::Loopback)
            && libc::unshare(libc::CLONE_NEWNET) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    if matches!(net, NetMode::Loopback) {
        netns_loopback::bring_up_lo()?;
    }
    Ok(())
}

unsafe fn write_proc_file(path_with_nul: &[u8], data: &[u8]) -> std::io::Result<()> {
    let fd = unsafe {
        libc::open(
            path_with_nul.as_ptr() as *const libc::c_char,
            libc::O_WRONLY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut written: usize = 0;
    while written < data.len() {
        let r = unsafe {
            libc::write(
                fd,
                data.as_ptr().add(written) as *const libc::c_void,
                data.len() - written,
            )
        };
        if r < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }
        if r == 0 {
            unsafe { libc::close(fd) };
            return Err(std::io::Error::other("short write to proc file"));
        }
        written += r as usize;
    }
    unsafe { libc::close(fd) };
    Ok(())
}
