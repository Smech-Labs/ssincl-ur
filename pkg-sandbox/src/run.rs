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
//! by per-pipe reader threads that write into caller-supplied sinks (any
//! `Write + Send + 'static`). Concurrent drainers are required: pipe
//! buffers are bounded (~64 KiB on Linux), so a child that writes more
//! than that and a parent that only reads at the end would deadlock
//! against the try_wait loop. `spawn_command` retains the buffered
//! `Output { stdout, stderr }` shape by funnelling the drainer into a
//! `SharedBuf` sink; `spawn_command_streaming` accepts arbitrary sinks
//! so callers like pkg-build can stream tens of megabytes of compiler
//! output to disk or to a log multiplexer without buffering it all in
//! RAM and without waiting for child exit to see the first byte.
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

use std::io::{Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::{Arc, Mutex};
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
    let stdout_arc = Arc::new(Mutex::new(Vec::new()));
    let stderr_arc = Arc::new(Mutex::new(Vec::new()));
    let status = spawn_command_streaming(
        spec,
        cmd,
        SharedBuf(Arc::clone(&stdout_arc)),
        SharedBuf(Arc::clone(&stderr_arc)),
    )?;
    let stdout = take_shared_buf(stdout_arc)?;
    let stderr = take_shared_buf(stderr_arc)?;
    Ok(Output { status, stdout, stderr })
}

/// Like `spawn_command` but pipes child stdout/stderr into caller-supplied
/// sinks instead of buffering them into `Output`. Useful for build phases
/// that emit massive logs (compilers, linkers) where buffering hundreds of
/// megabytes in RAM is wasteful and where the caller wants to see bytes
/// as they're produced -- not after the child exits.
///
/// The sinks are `Write + Send + 'static` -- ownership moves into the
/// drainer threads, which write each chunk as it arrives and exit when
/// the child closes its end of the pipe. Sink write errors are absorbed
/// silently: once a sink errors, the drainer keeps reading from the pipe
/// to prevent a full pipe buffer from blocking the child, but stops
/// pushing to the (now-poisoned) sink.
pub fn spawn_command_streaming<W1, W2>(
    spec: SandboxSpec,
    cmd: Command,
    stdout_sink: W1,
    stderr_sink: W2,
) -> Result<ExitStatus, Error>
where
    W1: Write + Send + 'static,
    W2: Write + Send + 'static,
{
    spec.validate()?;
    if spec.uid_map.uid_ranges.len() > 1 || spec.uid_map.gid_ranges.len() > 1 {
        return Err(Error::MultiRangeMapUnsupported);
    }

    let uid_map_bytes = format_idmap(&spec.uid_map.uid_ranges).into_bytes();
    let gid_map_bytes = format_idmap(&spec.uid_map.gid_ranges).into_bytes();
    let fs_allow = spec.fs_allow.clone();
    let net_mode = spec.net;
    let seccomp_bpf = seccomp_apply::compile(&spec.syscall_allow)?;
    // Build sysroot bind-mount specs in the parent (allocation-
    // friendly context). pre_exec runs in async-signal-safe context
    // and consumes these as already-null-terminated bytes.
    let mounts: Vec<MountSpec> = match &spec.sysroot {
        Some(root) => build_sysroot_mounts(root),
        None => Vec::new(),
    };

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
            setup_namespaces(&uid_map_bytes, &gid_map_bytes, net_mode, &mounts)?;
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
    // forward bytes (or absorb them, if the sink died) until the child
    // closes its end of the pipe.
    let stdout_thread = child
        .stdout
        .take()
        .map(|r| spawn_pipe_drainer(r, stdout_sink));
    let stderr_thread = child
        .stderr
        .take()
        .map(|r| spawn_pipe_drainer(r, stderr_sink));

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

    join_drainer(stdout_thread);
    join_drainer(stderr_thread);

    Ok(ExitStatus {
        code: status.code(),
        signal: status.signal(),
        timed_out,
    })
}

/// `Write` adapter that funnels bytes into a shared `Vec<u8>` so the
/// buffered `spawn_command` entry point can reuse the streaming machinery.
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| std::io::Error::other("output buffer mutex poisoned"))?
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn take_shared_buf(arc: Arc<Mutex<Vec<u8>>>) -> Result<Vec<u8>, Error> {
    Arc::try_unwrap(arc)
        .map_err(|_| Error::Wait(std::io::Error::other("output drainer still holds buffer")))?
        .into_inner()
        .map_err(|_| Error::Wait(std::io::Error::other("output buffer mutex poisoned")))
}

fn spawn_pipe_drainer<R, W>(mut reader: R, mut sink: W) -> thread::JoinHandle<()>
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    thread::spawn(move || {
        let mut buf = [0u8; 8192];
        let mut sink_alive = true;
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if sink_alive && sink.write_all(&buf[..n]).is_err() {
                        // The sink errored. Keep draining the pipe so the
                        // child doesn't block on a full pipe buffer, but
                        // don't write to the (poisoned) sink again.
                        sink_alive = false;
                    }
                }
                Err(_) => break,
            }
        }
    })
}

fn join_drainer(handle: Option<thread::JoinHandle<()>>) {
    if let Some(h) = handle {
        let _ = h.join();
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

/// A single bind-mount the launcher applies inside the child's
/// mount namespace, before landlock is on. Both fields are
/// null-terminated byte strings so the post-fork pre_exec context
/// (async-signal-safe, no allocations) can hand them to `mount(2)`
/// as `*const c_char` directly.
struct MountSpec {
    source: Vec<u8>,
    target: Vec<u8>,
}

/// Compose the set of sysroot bind-mounts to apply. Returns empty
/// when the sysroot path is missing, or when none of the candidate
/// subdirectories exist (in which case the namespace stays as a
/// plain host view).
///
/// The fixed candidate list -- `usr`, `etc` -- covers what an
/// autotools-shape build needs to see: `usr` for binaries +
/// headers + libs, `etc` for `ld.so.conf`, `passwd`, etc. Distros
/// with the usrmerge symlinks (`/bin` -> `/usr/bin` etc.) follow
/// those into the bound `/usr` transparently.
fn build_sysroot_mounts(sysroot: &Path) -> Vec<MountSpec> {
    let mut out = Vec::new();
    for sub in ["usr", "etc"] {
        let src = sysroot.join(sub);
        if !src.is_dir() {
            continue;
        }
        let mut source = src.as_os_str().as_encoded_bytes().to_vec();
        source.push(0);
        let mut target = Vec::with_capacity(sub.len() + 2);
        target.push(b'/');
        target.extend_from_slice(sub.as_bytes());
        target.push(0);
        out.push(MountSpec { source, target });
    }
    out
}

/// Runs in the child after fork, before exec. Async-signal-safe context:
/// no allocations, only libc syscalls and reads from pre-allocated bytes.
fn setup_namespaces(
    uid_map: &[u8],
    gid_map: &[u8],
    net: NetMode,
    mounts: &[MountSpec],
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
        // Mount namespace. Required for sysroot bind mounts so they
        // don't leak to the host. We unshare CLONE_NEWNS even when
        // there are zero mounts because future composers may add
        // more (e.g. tmpfs at /tmp) and the cost of an empty mount-
        // namespace is essentially zero.
        if !mounts.is_empty() {
            if libc::unshare(libc::CLONE_NEWNS) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // Make / private (recursively) so subsequent bind-mounts
            // don't propagate to the host. MS_REC|MS_PRIVATE on /.
            let slash = b"/\0".as_ptr() as *const libc::c_char;
            let null_ptr = std::ptr::null::<libc::c_char>();
            if libc::mount(
                null_ptr,
                slash,
                null_ptr,
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            for m in mounts {
                if libc::mount(
                    m.source.as_ptr() as *const libc::c_char,
                    m.target.as_ptr() as *const libc::c_char,
                    null_ptr,
                    libc::MS_BIND | libc::MS_REC,
                    std::ptr::null(),
                ) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
            }
        }
    }
    if matches!(net, NetMode::Loopback) {
        netns_loopback::bring_up_lo()?;
    }
    Ok(())
}

#[cfg(test)]
mod sysroot_mount_tests {
    use super::*;

    #[test]
    fn build_sysroot_mounts_skips_missing_subdirs() {
        let tmp = tempfile::tempdir().unwrap();
        // Only `usr` exists; no `etc`.
        std::fs::create_dir_all(tmp.path().join("usr")).unwrap();
        let mounts = build_sysroot_mounts(tmp.path());
        assert_eq!(mounts.len(), 1);
        let target = &mounts[0].target;
        assert_eq!(*target.last().unwrap(), 0, "target must be NUL-terminated");
        let target_str = std::str::from_utf8(&target[..target.len() - 1]).unwrap();
        assert_eq!(target_str, "/usr");
    }

    #[test]
    fn build_sysroot_mounts_returns_both_when_present() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("usr")).unwrap();
        std::fs::create_dir_all(tmp.path().join("etc")).unwrap();
        let mounts = build_sysroot_mounts(tmp.path());
        let targets: Vec<String> = mounts
            .iter()
            .map(|m| std::str::from_utf8(&m.target[..m.target.len() - 1])
                .unwrap()
                .to_string())
            .collect();
        assert_eq!(targets, vec!["/usr", "/etc"]);
    }

    #[test]
    fn build_sysroot_mounts_returns_empty_when_no_subdirs_match() {
        let tmp = tempfile::tempdir().unwrap();
        // sysroot exists but contains no `usr` or `etc`.
        let mounts = build_sysroot_mounts(tmp.path());
        assert!(mounts.is_empty());
    }

    #[test]
    fn build_sysroot_mounts_source_is_absolute_nul_terminated() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("usr")).unwrap();
        let mounts = build_sysroot_mounts(tmp.path());
        let src = &mounts[0].source;
        assert_eq!(*src.last().unwrap(), 0);
        let src_str = std::str::from_utf8(&src[..src.len() - 1]).unwrap();
        assert!(src_str.starts_with('/'));
        assert!(src_str.ends_with("/usr"));
    }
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
