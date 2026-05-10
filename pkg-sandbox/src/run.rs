//! Sandbox launcher.
//!
//! This slice implements userns isolation only: `unshare(CLONE_NEWUSER)` in
//! the child via `pre_exec`, then write `/proc/self/setgroups` (deny),
//! `/proc/self/uid_map`, `/proc/self/gid_map` to install the requested
//! mapping. The child then `exec`s the target. The parent polls
//! `try_wait` against the spec's timeout and `SIGKILL`s the child if it
//! overruns.
//!
//! Landlock filesystem rules and seccomp syscall filters land in
//! subsequent slices behind this same launcher; they slot into the
//! `setup_namespaces` pre_exec callback alongside the userns step.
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

use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::PathBuf;
use std::process::{Command as StdCommand, Stdio};
use std::time::{Duration, Instant};

use crate::{Error, IdRange, NetMode, SandboxSpec, landlock_apply};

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

pub fn spawn_command(spec: SandboxSpec, cmd: Command) -> Result<ExitStatus, Error> {
    spec.validate()?;
    if spec.uid_map.uid_ranges.len() > 1 || spec.uid_map.gid_ranges.len() > 1 {
        return Err(Error::MultiRangeMapUnsupported);
    }
    if matches!(spec.net, NetMode::Loopback) {
        return Err(Error::NetModeNotSupported(spec.net));
    }

    let uid_map_bytes = format_idmap(&spec.uid_map.uid_ranges).into_bytes();
    let gid_map_bytes = format_idmap(&spec.uid_map.gid_ranges).into_bytes();
    let fs_allow = spec.fs_allow.clone();
    let net_mode = spec.net;

    let mut std_cmd = StdCommand::new(&cmd.program);
    std_cmd.args(&cmd.args);
    std_cmd.current_dir(&spec.working_dir);
    std_cmd.env_clear();
    for (k, v) in &spec.env {
        std_cmd.env(k, v);
    }
    std_cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    unsafe {
        std_cmd.pre_exec(move || {
            setup_namespaces(&uid_map_bytes, &gid_map_bytes, net_mode)?;
            landlock_apply::apply(&fs_allow)?;
            Ok(())
        });
    }

    let mut child = std_cmd.spawn().map_err(Error::Spawn)?;

    let start = Instant::now();
    loop {
        match child.try_wait().map_err(Error::Wait)? {
            Some(status) => {
                return Ok(ExitStatus {
                    code: status.code(),
                    signal: status.signal(),
                    timed_out: false,
                });
            }
            None => {}
        }
        if start.elapsed() >= spec.timeout {
            // SIGKILL is a best-effort safety net. The child is still in
            // our process tree (no successful wait yet), so the pid is
            // ours to signal -- no PID-reuse race here.
            unsafe {
                libc::kill(child.id() as libc::pid_t, libc::SIGKILL);
            }
            let status = child.wait().map_err(Error::Wait)?;
            return Ok(ExitStatus {
                code: status.code(),
                signal: status.signal(),
                timed_out: true,
            });
        }
        std::thread::sleep(Duration::from_millis(20));
    }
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
        // we now have inside the userns we just entered.
        if matches!(net, NetMode::None) && libc::unshare(libc::CLONE_NEWNET) != 0 {
            return Err(std::io::Error::last_os_error());
        }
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
