//! Sandbox launcher.
//!
//! Inside the child via `pre_exec` (`child_setup`): a new session;
//! `unshare(CLONE_NEWUSER)` and the uid/gid maps; UTS, network (None and
//! Loopback, the latter with lo UP), IPC and PID namespaces, the payload
//! becoming PID 1; a mount namespace with the sysroot binds or the pivot;
//! landlock; the capability drop; the uname listener (when `kernel` is
//! set); every fd above 2 marked CLOEXEC; the seccomp filter. The child
//! then `exec`s the target. The parent polls
//! `try_wait` against the spec's timeout and kills PID 1 if it overruns.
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
//! Single-range uid/gid maps (one inside-range, one outside-range) are
//! written by the child itself into `/proc/self/uid_map` -- the kernel
//! lets an unprivileged process do that for its own outside-uid only.
//! Multi-range maps require the setuid `newuidmap` / `newgidmap` helpers
//! (shadow-utils) because they cover outside-uids the unprivileged
//! process doesn't own. The host must have:
//!
//! - `/etc/subuid` and `/etc/subgid` granting the caller a subordinate
//!   range (typical default: 65536 contiguous uids).
//! - `newuidmap` and `newgidmap` installed and setuid-root.
//!
//! When either is missing the launcher errors with
//! `Error::NewuidmapUnavailable` rather than silently degrading.
//!
//! Coordination for the multi-range path: the parent creates two pipes
//! before spawn. In `pre_exec` the child unshares CLONE_NEWUSER, writes
//! `setgroups=deny`, sends its PID to the parent over one pipe, then
//! blocks reading from the other pipe. A helper thread in the parent
//! reads the child PID, invokes `newuidmap` and `newgidmap` against it,
//! then writes a one-byte signal to wake the child. The child continues
//! its post-userns setup (NEWNET, bind mounts, landlock, seccomp) and
//! `exec`s. Single-range callers skip the helper thread entirely.
//!
//! `pre_exec` runs after `fork` in async-signal-safe context: no
//! allocations, no locks. We keep all formatting in the parent and pass
//! pre-built `String`s into the closure; inside the closure we only call
//! libc syscalls and read from already-allocated buffers.

#![allow(unsafe_code)]

use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::{
    Error, IdRange, NetMode, SandboxSpec, coverage, landlock_apply, netns_loopback, seccomp_apply,
};

/// Max wait for a pipe drainer after the command's namespace is torn down,
/// before abandoning it. The PID namespace already guarantees no descendant
/// outlives PID 1, so this is a hard ceiling rather than the primary guard --
/// it can never let a stray writer wedge the caller.
const DRAIN_GRACE: Duration = Duration::from_secs(5);

/// Ceiling on one newuidmap/newgidmap run. It takes milliseconds; one that
/// hangs would otherwise hold MULTI_RANGE_LOCK and every later spawn with it.
const IDMAP_HELPER_DEADLINE: Duration = Duration::from_secs(10);

/// Held from the idmap pipes' creation until the helper is joined, so at
/// most one multi-range child is ever parked before exec. A parked child
/// holds every fd open at its fork -- a second spawn's proceed pipe
/// included -- and a refused helper's child then never sees EOF.
static MULTI_RANGE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub program: PathBuf,
    pub args: Vec<String>,
    /// Optional per-command working directory override. When
    /// `Some(p)`, the child runs with cwd = `p` (must already exist
    /// in the sandbox view). When `None`, the child inherits
    /// `SandboxSpec.working_dir`. Used by the autotools probe to
    /// run configure / make / install in a `build/` subdir for
    /// projects that require (or benefit from) an out-of-tree
    /// build -- glibc, binutils, gcc, llvm, ...
    pub cwd: Option<PathBuf>,
}

impl Command {
    pub fn new(program: impl Into<PathBuf>) -> Command {
        Command {
            program: program.into(),
            args: Vec::new(),
            cwd: None,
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

    /// Set the cwd for this command. The path is interpreted in
    /// the sandbox view (so e.g. `/build/build` when the sandbox
    /// pivots `/build`).
    pub fn cwd(mut self, p: impl Into<PathBuf>) -> Command {
        self.cwd = Some(p.into());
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
    let stdout = take_shared_buf(&stdout_arc);
    let stderr = take_shared_buf(&stderr_arc);
    Ok(Output {
        status,
        stdout,
        stderr,
    })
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
    let needs_helpers = spec.uid_map.uid_ranges.len() > 1 || spec.uid_map.gid_ranges.len() > 1;
    if needs_helpers {
        ensure_idmap_helpers_available()?;
    }

    landlock_apply::check_abi()?;
    let landlock_plan = landlock_apply::plan(&spec.fs_allow);
    let seccomp_bpf = seccomp_apply::compile(&spec.syscall_allow, spec.seccomp_deny_action)?;
    let mounts: Vec<MountSpec> = match &spec.sysroot {
        Some(root) => build_sysroot_mounts(root, spec.sysroot_binds.as_deref()),
        None => Vec::new(),
    };
    let no_pivot_masks = spec.work_dir.is_none() && spec.net != NetMode::Full;
    let run_masks = if no_pivot_masks {
        run_masks(&mounts)
    } else {
        Vec::new()
    };
    let tmp_mask = if no_pivot_masks {
        tmp_mask(&mounts, &spec.fs_allow)
    } else {
        None
    };

    // When work_dir is set, the child pivot_roots into a tmpfs
    // root we build inside its namespace. The scratch tempdir
    // lives under spec.scratch_base and stays alive until this fn
    // returns; the child's tmpfs mount over it keeps the inode
    // pinned while the build runs.
    let (pivot, _scratch_keepalive) = match &spec.work_dir {
        Some(wd) => {
            let (p, td) =
                build_pivot_root_spec(wd, spec.sysroot.as_deref(), spec.scratch_base.as_deref())?;
            (Some(p), Some(td))
        }
        None => (None, None),
    };

    let mut std_cmd = StdCommand::new(&cmd.program);
    std_cmd.args(&cmd.args);
    // Per-command cwd overrides the sandbox default; both are sandbox-view
    // paths, and under pivot that view only exists after the pivot.
    let effective_cwd: &Path = cmd.cwd.as_deref().unwrap_or(&spec.working_dir);
    let cwd_after_pivot = pivot.is_some().then(|| nul_path(effective_cwd));
    if pivot.is_none() {
        std_cmd.current_dir(effective_cwd);
    }
    std_cmd.env_clear();
    for (k, v) in &spec.env {
        std_cmd.env(k, v);
    }
    std_cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // Multi-range: the child sends its PID over the pid pipe and blocks on
    // the proceed pipe while a helper thread runs newuidmap/newgidmap.
    // The parent's copies of the child-side pipe ends (pid_wr, proceed_rd)
    // stay owned here and drop right after spawn, so read_child_pid sees EOF
    // if the child dies before writing and no spawn leaks them.
    let _multi_range_guard =
        needs_helpers.then(|| MULTI_RANGE_LOCK.lock().unwrap_or_else(|e| e.into_inner()));
    let mut parent_child_ends: Vec<OwnedFd> = Vec::new();
    let (idmap, helper_handle) = if needs_helpers {
        let (pid_rd, pid_wr) = create_pipe().map_err(Error::IdmapSyncPipe)?;
        let (proceed_rd, proceed_wr) = create_pipe().map_err(Error::IdmapSyncPipe)?;
        // The fork hands the child a copy of *both* ends of both pipes. Its
        // own copy of proceed_wr would keep the proceed pipe from ever
        // reaching EOF -- the child would be holding open the end it is
        // waiting on, so a failed helper wedges it forever. The child closes
        // the two ends it has no use for before it blocks.
        let idmap = Idmap::Helper {
            pid_wr: pid_wr.as_raw_fd(),
            proceed_rd: proceed_rd.as_raw_fd(),
            close: [pid_rd.as_raw_fd(), proceed_wr.as_raw_fd()],
        };
        parent_child_ends.push(pid_wr);
        parent_child_ends.push(proceed_rd);
        let uid_ranges = spec.uid_map.uid_ranges.clone();
        let gid_ranges = spec.uid_map.gid_ranges.clone();
        let helper = thread::spawn(move || -> Result<(), HelperFail> {
            // proceed_wr is owned here so it closes on every exit path, panics
            // included: the child reads EOF as "the helper failed" and bails.
            let pid = read_child_pid(pid_rd)?;
            invoke_idmap_helper(
                "/usr/bin/newuidmap",
                pid,
                &uid_ranges,
                Error::NewuidmapFailed,
            )?;
            invoke_idmap_helper(
                "/usr/bin/newgidmap",
                pid,
                &gid_ranges,
                Error::NewgidmapFailed,
            )?;
            wake_child(proceed_wr.as_raw_fd())?;
            Ok(())
        });
        (idmap, Some(helper))
    } else {
        let idmap = Idmap::Direct {
            uid: format_idmap(&spec.uid_map.uid_ranges).into_bytes(),
            gid: format_idmap(&spec.uid_map.gid_ranges).into_bytes(),
        };
        (idmap, None)
    };
    let (uts, uts_fds) = match &spec.kernel {
        Some(k) => {
            let (uts, fds) = crate::uts_notify::UtsNotify::new(k).map_err(launcher_pipes)?;
            (Some(uts), Some(fds))
        }
        None => (None, None),
    };
    let (pid1_rd, pid1_wr) = create_pipe().map_err(launcher_pipes)?;
    let (step_rd, step_wr) = create_pipe().map_err(launcher_pipes)?;
    unsafe { libc::fcntl(step_rd.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
    let profile = coverage::Profile::open();
    let setup = ChildSetup {
        idmap,
        pid1_wr: pid1_wr.as_raw_fd(),
        step_wr: step_wr.as_raw_fd(),
        net: spec.net,
        hostname: spec.hostname.as_ref().map(|h| h.as_bytes().to_vec()),
        uts,
        mounts,
        run_masks,
        tmp_mask,
        pivot,
        cwd_after_pivot,
        landlock: landlock_plan,
        seccomp: seccomp_bpf,
        profile: profile.sink(),
    };
    unsafe {
        std_cmd.pre_exec(move || child_setup(&setup));
    }

    let spawn_result = std_cmd.spawn();
    drop(parent_child_ends);
    drop(pid1_wr);
    drop(step_wr);
    drop(uts_fds);
    let spawn_result =
        spawn_result.map_err(|e| setup_error(read_step(&step_rd), e, &spec.fs_allow));
    // The helper may still be blocked on a pipe whether spawn succeeded or
    // failed, so always join it before deciding which error to report.
    let helper_fail = match helper_handle.map(|h| h.join()) {
        None | Some(Ok(Ok(()))) => None,
        Some(Ok(Err(f))) => Some(f),
        Some(Err(_)) => Some(HelperFail::Failed(Error::IdmapSyncPipe(
            std::io::Error::other("idmap helper thread panicked"),
        ))),
    };
    if let Some(fail) = helper_fail {
        let spawn_err = match spawn_result {
            Ok(mut c) => {
                unsafe {
                    libc::kill(c.id() as libc::pid_t, libc::SIGKILL);
                }
                let _ = c.wait();
                None
            }
            Err(e) => Some(e),
        };
        return Err(helper_failure_error(fail, spawn_err));
    }
    drop(_multi_range_guard);
    let mut child = spawn_result?;
    let pid1 = open_pid1(pid1_rd, child.id() as libc::pid_t);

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

    // `child` is the supervisor (a process-group leader via setpgid in
    // pre_exec); the payload runs as PID 1 of a PID namespace nested under
    // it. Killing PID 1 makes the kernel reap the entire namespace. PID 1 can
    // leave the group (setsid) and clear its parent-death signal, so it is
    // killed through its pidfd; the group kill covers the supervisor.
    let pgid = child.id() as libc::pid_t;
    let kill_pid1 = || unsafe {
        if let Some(fd) = &pid1 {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                fd.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            );
        }
    };
    let start = Instant::now();
    let (status, timed_out) = loop {
        if let Some(status) = child.try_wait().map_err(Error::Wait)? {
            break (status, false);
        }
        if start.elapsed() >= spec.timeout {
            kill_pid1();
            // The supervisor is unreaped here, so the group number is
            // still ours.
            unsafe { libc::kill(-pgid, libc::SIGKILL) };
            let status = child.wait().map_err(Error::Wait)?;
            break (status, true);
        }
        thread::sleep(Duration::from_millis(20));
    };

    // Normally redundant: the supervisor only exits once PID 1 is gone. A
    // supervisor killed from outside can leave PID 1 behind, though. No
    // group kill: the reaped supervisor's pgid may already be reused.
    kill_pid1();

    // Bounded drain: with the namespace torn down the pipe write-ends close
    // and the drainers see EOF promptly. The PID namespace guarantees no
    // descendant outlives PID 1, so nothing can wedge the pipe here; the cap
    // stays only as a hard ceiling -- abandon the drainer (its captured-so-far
    // output stands) rather than ever block the caller.
    join_drainer_bounded(stdout_thread, DRAIN_GRACE);
    join_drainer_bounded(stderr_thread, DRAIN_GRACE);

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

/// A drainer abandoned after DRAIN_GRACE still holds its clone of the
/// buffer, so take the bytes rather than demand sole ownership.
fn take_shared_buf(buf: &Mutex<Vec<u8>>) -> Vec<u8> {
    std::mem::take(&mut *buf.lock().unwrap_or_else(|e| e.into_inner()))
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
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    })
}

/// Join a pipe-drainer, abandoning it after `grace` (see DRAIN_GRACE).
/// Captured output read so far is unaffected.
fn join_drainer_bounded(handle: Option<thread::JoinHandle<()>>, grace: Duration) {
    if let Some(h) = handle {
        let start = Instant::now();
        while !h.is_finished() {
            if start.elapsed() >= grace {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = h.join();
    }
}

/// Put the child in a new session. It leads its own process group, so the
/// timeout path can kill the supervisor by group (PID 1 itself is killed by
/// pidfd), and it has no controlling terminal: a sandbox started from a
/// shell would otherwise share the operator's, and /dev/tty would reach it.
/// Async-signal-safe.
fn new_session() -> std::io::Result<()> {
    // SAFETY: setsid is async-signal-safe; we are in the pre-exec child,
    // which a fresh fork never makes a group leader, so it cannot EPERM.
    if unsafe { libc::setsid() } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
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
#[derive(Clone)]
struct MountSpec {
    source: Vec<u8>,
    target: Vec<u8>,
}

/// Pre-built bytes for the pivot_root layout the child constructs.
/// All paths are NUL-terminated so the async-signal-safe `pre_exec`
/// context can hand them to `mount(2)` / `mkdir(2)` / pivot_root(2)
/// directly without any in-child allocation.
///
/// Parent ownership of the scratch directory lifetime is held by a
/// separate `tempfile::TempDir` handle kept in the launcher; the
/// pre_exec child rmounts a tmpfs onto the scratch path and then
/// pivots into it, so the host-side scratch dir is just an inode
/// anchor and gets cleaned up when the parent's `TempDir` drops.
struct PivotRootSpec {
    scratch: Vec<u8>,
    usr_target: Vec<u8>,
    etc_target: Vec<u8>,
    dev_target: Vec<u8>,
    proc_target: Vec<u8>,
    tmp_target: Vec<u8>,
    build_target: Vec<u8>,
    oldroot_target: Vec<u8>,
    usr_source: Vec<u8>,
    /// None when a sysroot has no etc/: /etc is then an empty directory.
    etc_source: Option<Vec<u8>>,
    work_dir_source: Vec<u8>,
    /// Usrmerge-style top-level symlinks created inside the
    /// tmpfs root: `(linkpath, target)`. Each entry creates
    /// `linkpath -> target`, with `linkpath` rooted under the
    /// scratch dir and `target` a relative path under `usr/`.
    ///
    /// Symlinks (rather than bind mounts) are required so that
    /// the kernel resolves e.g. `/lib64/ld-linux-x86-64.so.2`
    /// through the symlink to `/usr/lib64/...` -- which lands
    /// under landlock's `/usr` PathBeneath rule. A bind-mount
    /// of `/lib64` would create a separate mount tree that
    /// landlock would not associate with the `/usr` rule, and
    /// every binary load would EACCES.
    usrmerge_links: Vec<(Vec<u8>, Vec<u8>)>,
    /// Host device nodes bound one by one onto empty files in the new
    /// `/dev` tmpfs: `(host node, target)`.
    dev_nodes: Vec<(Vec<u8>, Vec<u8>)>,
    dev_pts: Vec<u8>,
    dev_shm: Vec<u8>,
    /// `(linkpath, target)` symlinks inside the new `/dev`.
    dev_links: Vec<(Vec<u8>, Vec<u8>)>,
}

/// The only host device nodes a pivoted sandbox sees. Everything else a
/// build could open through a host /dev bind (kvm, fuse, dri render nodes,
/// block devices) stays out, whatever landlock grants on /dev.
const DEV_NODES: [&str; 6] = ["null", "zero", "full", "random", "urandom", "tty"];

const DEV_LINKS: [(&str, &str); 5] = [
    ("ptmx", "pts/ptmx"),
    ("fd", "/proc/self/fd"),
    ("stdin", "/proc/self/fd/0"),
    ("stdout", "/proc/self/fd/1"),
    ("stderr", "/proc/self/fd/2"),
];

pub(crate) fn nul_path(p: &Path) -> Vec<u8> {
    let mut v = p.as_os_str().as_encoded_bytes().to_vec();
    v.push(0);
    v
}

/// Build a `PivotRootSpec` plus the host scratch tempdir whose
/// lifetime the launcher keeps until after the child exits.
///
/// The scratch dir is `mkdtemp`'d under `scratch_base`, or under
/// `std::env::temp_dir()` when the caller names none. It is a bare
/// mountpoint (a tmpfs lands on it immediately), so it needs one inode
/// and no space -- but an inode on a filesystem that has one to spare.
/// `/tmp` is usually a tmpfs with a fixed inode cap, and a caller that
/// launches sandboxes continuously will eventually meet that cap and
/// see every launch fail here with ENOSPC on a filesystem reporting
/// gigabytes free. Hence `SandboxSpec::scratch_base`.
fn build_pivot_root_spec(
    work_dir: &Path,
    sysroot: Option<&Path>,
    scratch_base: Option<&Path>,
) -> Result<(PivotRootSpec, tempfile::TempDir), Error> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(".ur-sandbox-");
    let scratch_td = match scratch_base {
        // Create the base first: a caller-named directory that does not
        // exist yet would otherwise fail here as ENOENT, reported as the
        // same PivotScratch error that means "out of inodes".
        Some(base) => {
            std::fs::create_dir_all(base).map_err(Error::PivotScratch)?;
            builder.tempdir_in(base)
        }
        None => builder.tempdir(),
    }
    .map_err(Error::PivotScratch)?;
    let scratch_path = scratch_td.path();
    let nul_join = |name: &str| -> Vec<u8> { nul_path(&scratch_path.join(name)) };

    let (usr_source, etc_source) = match sysroot {
        Some(sr) => {
            let etc = sr.join("etc");
            (
                nul_path(&sr.join("usr")),
                etc.is_dir().then(|| nul_path(&etc)),
            )
        }
        None => (b"/usr\0".to_vec(), Some(b"/etc\0".to_vec())),
    };

    // Symlinks `/<sub>` -> `usr/<sub>` so the kernel resolves
    // dynamic-linker references through them into /usr's
    // landlock-allowed tree. We skip subs that don't exist on
    // host -- on rare non-usrmerged hosts we'd need a different
    // strategy.
    let mut usrmerge_links: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for sub in ["bin", "sbin", "lib", "lib64"] {
        let src = std::path::Path::new("/").join(sub);
        if std::fs::symlink_metadata(&src).is_ok() {
            usrmerge_links.push((nul_join(sub), nul_path(&Path::new("usr").join(sub))));
        }
    }

    let spec = PivotRootSpec {
        scratch: nul_path(scratch_path),
        usr_target: nul_join("usr"),
        etc_target: nul_join("etc"),
        dev_target: nul_join("dev"),
        dev_nodes: DEV_NODES
            .iter()
            .map(|n| {
                (
                    nul_path(&Path::new("/dev").join(n)),
                    nul_join(&format!("dev/{n}")),
                )
            })
            .collect(),
        dev_pts: nul_join("dev/pts"),
        dev_shm: nul_join("dev/shm"),
        dev_links: DEV_LINKS
            .iter()
            .map(|(l, t)| (nul_join(&format!("dev/{l}")), nul_path(Path::new(t))))
            .collect(),
        proc_target: nul_join("proc"),
        tmp_target: nul_join("tmp"),
        build_target: nul_join("build"),
        oldroot_target: nul_join("oldroot"),
        usr_source,
        etc_source,
        work_dir_source: nul_path(work_dir),
        usrmerge_links,
    };
    Ok((spec, scratch_td))
}

/// Inside the pre_exec child, build the tmpfs-backed new root and
/// pivot into it. Caller must already have unshared NEWNS and made
/// `/` private. Async-signal-safe: only libc syscalls + reads from
/// pre-allocated buffers.
unsafe fn apply_pivot_root(spec: &PivotRootSpec) -> std::io::Result<()> {
    unsafe {
        let null_ptr = std::ptr::null::<libc::c_char>();
        let tmpfs_fs = c"tmpfs".as_ptr();
        let proc_fs = c"proc".as_ptr();
        let slash = c"/".as_ptr();
        let oldroot_after_pivot = c"/oldroot".as_ptr();

        let do_mount_data = |source: *const libc::c_char,
                             target: *const libc::c_char,
                             fstype: *const libc::c_char,
                             flags: libc::c_ulong,
                             data: *const libc::c_char|
         -> std::io::Result<()> {
            if libc::mount(source, target, fstype, flags, data as *const libc::c_void) != 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        };
        let do_mount = |source, target, fstype, flags| {
            do_mount_data(source, target, fstype, flags, std::ptr::null())
        };

        // 1. tmpfs as the future new root, mounted on top of the
        //    host scratch dir. From this point on everything we do
        //    inside it stays inside the namespace.
        do_mount(tmpfs_fs, spec.scratch.as_ptr() as *const _, tmpfs_fs, 0)?;

        // 1b. Force the new-root mode to 0755. A bare tmpfs mount
        //    derives its root mode from 0777 & ~umask, so an
        //    inherited restrictive umask can leave `/` non-readable
        //    to a build that runs as a different uid than the userns
        //    owner. getcwd's `..`-readdir fallback (coreutils `pwd`,
        //    autoreconf's Cwd) then fails with EACCES, the tool
        //    records an empty cwd, and a later chdir("") aborts the
        //    build. Pin it world-traversable+readable so `..` walks
        //    succeed regardless of umask.
        if libc::chmod(spec.scratch.as_ptr() as *const libc::c_char, 0o755) != 0 {
            return Err(std::io::Error::last_os_error());
        }

        // 2. mkdir the layout inside the tmpfs.
        for target in [
            &spec.usr_target,
            &spec.etc_target,
            &spec.dev_target,
            &spec.proc_target,
            &spec.tmp_target,
            &spec.build_target,
            &spec.oldroot_target,
        ] {
            if libc::mkdir(target.as_ptr() as *const libc::c_char, 0o755) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }

        // 3. Bind-mount host (or sysroot) /usr and /etc into the new root.
        do_mount(
            spec.usr_source.as_ptr() as *const _,
            spec.usr_target.as_ptr() as *const _,
            null_ptr,
            libc::MS_BIND | libc::MS_REC,
        )?;
        if let Some(etc) = &spec.etc_source {
            do_mount(
                etc.as_ptr() as *const _,
                spec.etc_target.as_ptr() as *const _,
                null_ptr,
                libc::MS_BIND | libc::MS_REC,
            )?;
        }

        // 3b. A curated /dev: a tmpfs holding the standard nodes bound from
        //     the host, a private devpts and a private /dev/shm. The userns
        //     child cannot mknod, so the nodes are binds onto empty files.
        do_mount_data(
            tmpfs_fs,
            spec.dev_target.as_ptr() as *const _,
            tmpfs_fs,
            libc::MS_NOSUID | libc::MS_NOEXEC,
            c"mode=0755".as_ptr(),
        )?;
        for (source, target) in &spec.dev_nodes {
            let fd = libc::open(
                target.as_ptr() as *const libc::c_char,
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o666,
            );
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::close(fd);
            do_mount(
                source.as_ptr() as *const _,
                target.as_ptr() as *const _,
                null_ptr,
                libc::MS_BIND,
            )?;
        }
        for dir in [&spec.dev_pts, &spec.dev_shm] {
            if libc::mkdir(dir.as_ptr() as *const libc::c_char, 0o755) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        do_mount_data(
            c"devpts".as_ptr(),
            spec.dev_pts.as_ptr() as *const _,
            c"devpts".as_ptr(),
            libc::MS_NOSUID | libc::MS_NOEXEC,
            c"newinstance,ptmxmode=0666,mode=0620".as_ptr(),
        )?;
        do_mount_data(
            tmpfs_fs,
            spec.dev_shm.as_ptr() as *const _,
            tmpfs_fs,
            libc::MS_NOSUID | libc::MS_NODEV,
            c"mode=1777".as_ptr(),
        )?;
        for (linkpath, target) in &spec.dev_links {
            if libc::symlink(
                target.as_ptr() as *const libc::c_char,
                linkpath.as_ptr() as *const libc::c_char,
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
        }

        // 4. Fresh procfs reflecting our PID namespace. We are PID 1 in it
        //    and hold CAP_SYS_ADMIN over the owning userns, so mount("proc",
        //    ...) is now permitted -- and gives /proc/<pid> consistent with
        //    the namespace's PIDs instead of leaking the host's. Plus a fresh
        //    tmpfs at /tmp.
        do_mount(proc_fs, spec.proc_target.as_ptr() as *const _, proc_fs, 0)?;
        do_mount(tmpfs_fs, spec.tmp_target.as_ptr() as *const _, tmpfs_fs, 0)?;

        // 4b. Usrmerge-style top-level symlinks: /bin -> usr/bin
        //     etc. Symlinks (not bind-mounts) so the kernel
        //     resolves /lib64/ld-linux-x86-64.so.2 through to
        //     /usr/lib64/..., which lands under landlock's /usr
        //     PathBeneath rule. A bind-mount would create a
        //     separate mount tree that landlock would not see as
        //     part of /usr, and every dynamic exec would EACCES.
        for (linkpath, target) in &spec.usrmerge_links {
            if libc::symlink(
                target.as_ptr() as *const libc::c_char,
                linkpath.as_ptr() as *const libc::c_char,
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
        }

        // 5. Bind the caller's host work_dir at the canonical
        //    in-sandbox `/build`. This is the actual point of the
        //    whole dance: the probe's build commands embed `/build`
        //    instead of a per-run host path.
        do_mount(
            spec.work_dir_source.as_ptr() as *const _,
            spec.build_target.as_ptr() as *const _,
            null_ptr,
            libc::MS_BIND | libc::MS_REC,
        )?;

        // 6. pivot_root into the new root, detaching the old root
        //    at `<new_root>/oldroot`.
        if libc::syscall(
            libc::SYS_pivot_root,
            spec.scratch.as_ptr() as *const libc::c_char,
            spec.oldroot_target.as_ptr() as *const libc::c_char,
        ) != 0
        {
            return Err(std::io::Error::last_os_error());
        }

        // 7. Reset cwd to the new root before umounting the old.
        if libc::chdir(slash) != 0 {
            return Err(std::io::Error::last_os_error());
        }

        // 8. Detach the old root. MNT_DETACH avoids EBUSY while
        //    inherited file descriptors / cwds still reference it.
        if libc::umount2(oldroot_after_pivot, libc::MNT_DETACH) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Compose the set of sysroot bind-mounts to apply. Returns empty
/// when the sysroot path is missing, or when none of the candidate
/// subdirectories exist (in which case the namespace stays as a
/// plain host view).
///
/// The default candidate list -- `usr`, `etc` -- covers what an
/// autotools-shape build needs to see: `usr` for binaries +
/// headers + libs, `etc` for `ld.so.conf`, `passwd`, etc. Distros
/// with the usrmerge symlinks (`/bin` -> `/usr/bin` etc.) follow
/// those into the bound `/usr` transparently. `subs` overrides it
/// (`SandboxSpec::sysroot_binds`); trigger execution against a
/// staged tree adds `var` and `run`, whose absence would send a
/// regenerated cache to the host and make a never-booted tree look
/// like a running system.
///
/// **Order is load-bearing.** The child applies these one after another and
/// each source is resolved by path *at that moment*, so a bind can hide a
/// later bind's source: with a sysroot at `/var/tmp/<stage>` -- the obvious
/// place to put one -- binding `var` made every later source vanish, and the
/// spawn died ENOENT. A subdirectory whose target is an ancestor of the
/// sysroot path therefore goes last. That is a complete fix, not a heuristic:
/// targets are single path components at `/` (`SandboxSpec::validate`
/// enforces it), and a path has exactly one first component, so at most one
/// bind can ever be in the way.
///
/// Pinning the sources as `O_PATH` handles in the parent and naming them to
/// the child through `/proc/self/fd/<n>` looks like the tidier fix and is
/// not: the handle carries the `vfsmount` of the namespace it was opened in,
/// and by the time the child binds it has unshared its own. `mount(2)` then
/// rejects the source with EINVAL.
fn build_sysroot_mounts(sysroot: &Path, subs: Option<&[String]>) -> Vec<MountSpec> {
    const DEFAULT_SUBS: [&str; 2] = ["usr", "etc"];
    let owned: Vec<&str> = match subs {
        Some(list) => list.iter().map(|s| s.as_str()).collect(),
        None => DEFAULT_SUBS.to_vec(),
    };

    let mut out = Vec::new();
    for sub in bind_order(sysroot, owned) {
        let src = sysroot.join(sub);
        if !src.is_dir() {
            continue;
        }
        out.push(MountSpec {
            source: nul_path(&src),
            target: nul_path(&Path::new("/").join(sub)),
        });
    }
    out
}

/// A bind whose target is an ancestor of the sysroot goes last (see
/// build_sysroot_mounts). Stable sort: only that one entry moves.
fn bind_order<'a>(sysroot: &Path, mut subs: Vec<&'a str>) -> Vec<&'a str> {
    subs.sort_by_key(|sub| sysroot.starts_with(Path::new("/").join(sub)));
    subs
}

/// Where a no-pivot sandbox gets an empty tmpfs instead of the host's
/// directory. Landlock V3 does not mediate connect(2) and a netns scopes
/// only abstract sockets, so the host's pathname sockets under /run (the
/// session and system bus, systemd, container engines) would be reachable.
/// A sysroot bind of `run` or `var` already replaces that view, so those
/// are left alone; a sysroot without `run/` gets the mask.
fn run_masks(mounts: &[MountSpec]) -> Vec<Vec<u8>> {
    let bound = |target: &[u8]| mounts.iter().any(|m| m.target == target);
    let mut out = Vec::new();
    if !bound(b"/run\0") && Path::new("/run").is_dir() {
        out.push(b"/run\0".to_vec());
    }
    let var_run_is_dir = std::fs::symlink_metadata("/var/run").is_ok_and(|m| m.is_dir());
    if !bound(b"/var\0") && var_run_is_dir {
        out.push(b"/var/run\0".to_vec());
    }
    out
}

/// A fresh /tmp for a no-pivot sandbox, with only the `fs_allow` grants at
/// or under /tmp bound back in. Landlock already confines the sandbox to
/// those paths, but connect(2) to a pathname socket is outside what it
/// mediates, so the rest of host /tmp (the X server's socket directory
/// among it) must not be there at all.
struct TmpMask {
    /// Granted paths, NUL-terminated, none beneath another.
    grants: Vec<Vec<u8>>,
    /// Directories between /tmp and a grant, created in order.
    dirs: Vec<Vec<u8>>,
    /// The child's O_PATH handles on the grants, opened before the mask
    /// hides them; pre-allocated so the child need not allocate.
    fds: Vec<std::sync::atomic::AtomicI32>,
}

fn tmp_mask(mounts: &[MountSpec], fs_allow: &[crate::FsRule]) -> Option<TmpMask> {
    let tmp = Path::new("/tmp");
    if mounts.iter().any(|m| m.target == b"/tmp\0") || !tmp.is_dir() {
        return None;
    }
    let mut under: Vec<&Path> = fs_allow
        .iter()
        .map(|r| r.path.as_path())
        .filter(|p| {
            p.starts_with(tmp) && !p.components().any(|c| c == std::path::Component::ParentDir)
        })
        .collect();
    under.sort();
    // A grant of /tmp itself leaves nothing to hide, and rebinding it would
    // stack the new tmpfs back on top of itself.
    if under.first() == Some(&tmp) {
        return None;
    }
    let mut grants: Vec<&Path> = Vec::new();
    for p in under {
        if !grants.iter().any(|g| p.starts_with(g)) {
            grants.push(p);
        }
    }
    let mut dirs: Vec<Vec<u8>> = Vec::new();
    for g in &grants {
        let mut ancestors: Vec<&Path> = g.ancestors().skip(1).take_while(|a| *a != tmp).collect();
        ancestors.reverse();
        for a in ancestors {
            let a = nul_path(a);
            if !dirs.contains(&a) {
                dirs.push(a);
            }
        }
    }
    Some(TmpMask {
        fds: grants
            .iter()
            .map(|_| std::sync::atomic::AtomicI32::new(-1))
            .collect(),
        grants: grants.iter().map(|g| nul_path(g)).collect(),
        dirs,
    })
}

/// Child side of `tmp_mask`. A grant missing on the host is skipped; its
/// landlock rule then fails with the path named.
unsafe fn mask_tmp(t: &TmpMask) -> std::io::Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    unsafe {
        for (g, slot) in t.grants.iter().zip(&t.fds) {
            let fd = libc::open(
                g.as_ptr() as *const libc::c_char,
                libc::O_PATH | libc::O_CLOEXEC,
            );
            if fd < 0 && *libc::__errno_location() != libc::ENOENT {
                return Err(std::io::Error::last_os_error());
            }
            slot.store(fd, Relaxed);
        }
        if libc::mount(
            c"tmpfs".as_ptr(),
            c"/tmp".as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            c"mode=1777".as_ptr() as *const libc::c_void,
        ) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        for d in &t.dirs {
            if libc::mkdir(d.as_ptr() as *const libc::c_char, 0o755) != 0
                && *libc::__errno_location() != libc::EEXIST
            {
                return Err(std::io::Error::last_os_error());
            }
        }
        for (g, slot) in t.grants.iter().zip(&t.fds) {
            let fd = slot.load(Relaxed);
            if fd < 0 {
                continue;
            }
            let target = g.as_ptr() as *const libc::c_char;
            let mut st: libc::stat = std::mem::zeroed();
            if libc::fstat(fd, &mut st) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                if libc::mkdir(target, 0o755) != 0 && *libc::__errno_location() != libc::EEXIST {
                    return Err(std::io::Error::last_os_error());
                }
            } else {
                let f = libc::open(
                    target,
                    libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                    0o644,
                );
                if f < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                libc::close(f);
            }
            // The handle was opened in this mount namespace, so its
            // /proc/self/fd link is a valid bind source. Zeroed buffer:
            // the NUL follows the digits.
            let mut source = [0u8; 32];
            let prefix = b"/proc/self/fd/";
            source[..prefix.len()].copy_from_slice(prefix);
            format_pid_into(fd, &mut source[prefix.len()..]);
            let r = libc::mount(
                source.as_ptr() as *const libc::c_char,
                target,
                std::ptr::null(),
                libc::MS_BIND | libc::MS_REC,
                std::ptr::null(),
            );
            libc::close(fd);
            if r != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

/// Unshare a UTS namespace and set a canonical nodename + empty NIS
/// domainname. No-op when `hostname` is None. Async-signal-safe: only
/// libc syscalls over the caller's pre-allocated bytes. Requires
/// CAP_SYS_ADMIN, which the surrounding user namespace provides.
unsafe fn apply_uts_hostname(hostname: Option<&[u8]>) -> std::io::Result<()> {
    let Some(name) = hostname else {
        return Ok(());
    };
    unsafe {
        if libc::unshare(libc::CLONE_NEWUTS) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::sethostname(name.as_ptr() as *const libc::c_char, name.len()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // Clear the NIS domainname so it cannot leak the host's value
        // into anything that reads it (perl appends it to cf_email).
        let none = b"(none)";
        if libc::setdomainname(none.as_ptr() as *const libc::c_char, none.len()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Create a PID namespace and fork so the payload becomes its PID 1.
///
/// `unshare(CLONE_NEWPID)` only places the caller's *future* children in the
/// new namespace, never the caller itself -- so a fork is required and the
/// payload must be that child. Runs in the pre_exec child, which is
/// single-threaded (fork(2) cloned only the calling thread), so fork here is
/// async-signal-safe. Returns `Ok(())` only in the grandchild -- PID 1 of the
/// new namespace -- which then continues the closure (mounts -> chdir ->
/// landlock -> seccomp -> exec payload). The parent stays in the host PID
/// namespace as a thin supervisor (`supervise_pid1_and_exit`) and never
/// returns.
///
/// This is what makes teardown escape-proof: killing PID 1 makes the kernel
/// reap the entire namespace, so a `setsid`-detached descendant (e.g. a
/// `meson test` child launched with start_new_session) can no longer outlive
/// the group kill the way it did when the process group was the only boundary.
unsafe fn enter_pid_namespace(
    pid1_report: libc::c_int,
    profile: &coverage::Sink,
    uts: Option<&crate::uts_notify::UtsNotify>,
) -> std::io::Result<()> {
    unsafe {
        if libc::unshare(libc::CLONE_NEWPID) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let pid = libc::fork();
        if pid < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if pid == 0 {
            // Grandchild: PID 1 of the new namespace. Arm a parent-death
            // backstop so a supervisor that dies without reaping us cannot
            // leave us lingering as an orphaned PID 1 that keeps the
            // namespace alive. Preserved across the upcoming execve.
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong);
            return Ok(());
        }
        supervise_pid1_and_exit(pid, pid1_report, profile, uts);
    }
}

/// Reap the namespace's PID 1 and `_exit` mirroring its status, so the
/// launcher's `wait(2)` on this supervisor observes the payload's real
/// outcome (a killing signal is re-raised; otherwise the exit code is
/// propagated). Never returns. Async-signal-safe: only libc syscalls, no
/// allocations.
unsafe fn supervise_pid1_and_exit(
    pid1: libc::pid_t,
    pid1_report: libc::c_int,
    profile: &coverage::Sink,
    uts: Option<&crate::uts_notify::UtsNotify>,
) -> ! {
    unsafe {
        // The launcher kills PID 1 by pidfd on timeout; it needs the host pid.
        let _ = write_all_fd(pid1_report, &pid1.to_ne_bytes());
        // Release every fd we inherited from std's spawn machinery. Crucially
        // this drops our copy of std's CLOEXEC exec-status pipe: the launcher
        // blocks in spawn() until that pipe reports EOF, which normally
        // arrives when the spawned child execs (CLOEXEC closes it). We never
        // exec -- PID 1 does -- so while we held a copy open, spawn() hung
        // forever and never started the stdout/stderr drainers, deadlocking
        // any payload that filled its pipe. PID 1 keeps its own copies in a
        // separate fd table, so exec-failure reporting still flows through it
        // and EOF now fires exactly when PID 1 execs. Dropping our stdio pipe
        // copies likewise lets the drainers see EOF from PID 1's tree alone.
        // The wait/mirror path below needs no fd; the uname listener needs
        // its socket.
        let mut keep = [-1 as libc::c_int; 2];
        if let Some(fd) = profile.supervisor_fd() {
            keep[0] = fd;
        }
        if let Some(u) = uts {
            keep[1] = u.rx;
        }
        close_all_except(keep);
        if let Some(u) = uts {
            u.serve(pid1);
        }
        let mut status: libc::c_int = 0;
        loop {
            let r = libc::waitpid(pid1, &mut status, 0);
            if r == pid1 {
                break;
            }
            if r < 0 && *libc::__errno_location() != libc::EINTR {
                libc::_exit(127);
            }
        }
        if libc::WIFSIGNALED(status) {
            let sig = libc::WTERMSIG(status);
            // Die of the same signal so the launcher's wait() reports it
            // faithfully (the seccomp probe tests assert signal == SIGSYS),
            // but suppress our own core: the payload's core is governed
            // separately by the seccomp deny action, and a second dump from
            // this supervisor would be pure churn.
            let no_core = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            libc::setrlimit(libc::RLIMIT_CORE, &no_core);
            libc::signal(sig, libc::SIG_DFL);
            profile.dump_supervisor();
            libc::raise(sig);
            libc::_exit(128 + sig);
        }
        profile.dump_supervisor();
        libc::_exit(libc::WEXITSTATUS(status));
    }
}

/// Close every fd but the (up to two) non-negative ones in `keep`.
/// Async-signal-safe.
unsafe fn close_all_except(mut keep: [libc::c_int; 2]) {
    if keep[0] > keep[1] {
        keep.swap(0, 1);
    }
    let mut from: libc::c_uint = 0;
    for fd in keep {
        if fd < 0 {
            continue;
        }
        let fd = fd as libc::c_uint;
        if fd > from {
            unsafe { libc::close_range(from, fd - 1, 0) };
        }
        from = fd + 1;
    }
    unsafe { libc::close_range(from, libc::c_uint::MAX, 0) };
}

/// How the child gets its uid/gid maps. Single-range maps are written by
/// the child itself; multi-range maps need the setuid helpers, which the
/// parent runs against the child's PID while it waits on `proceed_rd`.
enum Idmap {
    Direct {
        uid: Vec<u8>,
        gid: Vec<u8>,
    },
    Helper {
        pid_wr: libc::c_int,
        proceed_rd: libc::c_int,
        close: [libc::c_int; 2],
    },
}

/// Everything the child needs between fork and exec, built in the parent
/// so the child only issues syscalls over these buffers.
struct ChildSetup {
    idmap: Idmap,
    /// The supervisor reports PID 1's host pid here (see `open_pid1`).
    pid1_wr: libc::c_int,
    /// A failing step reports itself here (see `child_setup`).
    step_wr: libc::c_int,
    net: NetMode,
    /// Raw bytes, no NUL: sethostname takes an explicit length.
    hostname: Option<Vec<u8>>,
    uts: Option<crate::uts_notify::UtsNotify>,
    mounts: Vec<MountSpec>,
    /// Empty tmpfs mounts over host /run (see `run_masks`).
    run_masks: Vec<Vec<u8>>,
    tmp_mask: Option<TmpMask>,
    pivot: Option<PivotRootSpec>,
    /// The working directory in the post-pivot view, which does not exist
    /// on the host, so it is entered here rather than through std.
    cwd_after_pivot: Option<Vec<u8>>,
    landlock: landlock_apply::LandlockPlan,
    seccomp: Vec<seccompiler::BpfProgram>,
    profile: coverage::Sink,
}

/// The pre_exec steps, in order. A failing step reports itself to the
/// parent, since std forwards only the errno.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    ProcessGroup,
    UserNamespace,
    IdMap,
    Hostname,
    NetNamespace,
    IpcNamespace,
    PidNamespace,
    Mounts,
    Loopback,
    WorkingDir,
    Landlock,
    Capabilities,
    Uname,
    InheritedFds,
    Seccomp,
}

const STEPS: [Step; 15] = [
    Step::ProcessGroup,
    Step::UserNamespace,
    Step::IdMap,
    Step::Hostname,
    Step::NetNamespace,
    Step::IpcNamespace,
    Step::PidNamespace,
    Step::Mounts,
    Step::Loopback,
    Step::WorkingDir,
    Step::Landlock,
    Step::Capabilities,
    Step::Uname,
    Step::InheritedFds,
    Step::Seccomp,
];

impl Step {
    fn name(self) -> &'static str {
        match self {
            Step::ProcessGroup => "process group",
            Step::UserNamespace => "user namespace",
            Step::IdMap => "uid/gid map",
            Step::Hostname => "hostname",
            Step::NetNamespace => "network namespace",
            Step::IpcNamespace => "ipc namespace",
            Step::PidNamespace => "pid namespace",
            Step::Mounts => "mounts",
            Step::Loopback => "loopback",
            Step::WorkingDir => "working directory",
            Step::Landlock => "landlock",
            Step::Capabilities => "capabilities",
            Step::Uname => "uname listener",
            Step::InheritedFds => "inherited fds",
            Step::Seccomp => "seccomp",
        }
    }
}

/// The pre_exec body. On failure it writes the step (one byte) and the
/// landlock rule index (u32, MAX for none) to `step_wr`.
unsafe fn child_setup(c: &ChildSetup) -> std::io::Result<()> {
    let mut step = Step::ProcessGroup;
    let mut rule = u32::MAX;
    let r = unsafe { child_setup_steps(c, &mut step, &mut rule) };
    if r.is_err() {
        let mut report = [0u8; 5];
        report[0] = step as u8;
        report[1..].copy_from_slice(&rule.to_ne_bytes());
        let _ = unsafe { write_all_fd(c.step_wr, &report) };
        unsafe { c.profile.dump_setup() };
    }
    r
}

/// Async-signal-safe: only libc syscalls over the parent's pre-built
/// buffers, no allocation.
unsafe fn child_setup_steps(
    c: &ChildSetup,
    step: &mut Step,
    rule: &mut u32,
) -> std::io::Result<()> {
    unsafe {
        if let Idmap::Helper { close, .. } = &c.idmap {
            for fd in close {
                libc::close(*fd);
            }
        }
        new_session()?;
        *step = Step::UserNamespace;
        if libc::unshare(libc::CLONE_NEWUSER) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        *step = Step::IdMap;
        // setgroups must be denied before gid_map is written, by us or by
        // newgidmap. The kernel enforces this ordering.
        write_proc_file(b"/proc/self/setgroups\0", b"deny")?;
        match &c.idmap {
            Idmap::Direct { uid, gid } => {
                if !uid.is_empty() {
                    write_proc_file(b"/proc/self/uid_map\0", uid)?;
                }
                if !gid.is_empty() {
                    write_proc_file(b"/proc/self/gid_map\0", gid)?;
                }
            }
            Idmap::Helper {
                pid_wr, proceed_rd, ..
            } => {
                let mut buf = [0u8; 16];
                let len = format_pid_into(libc::getpid(), &mut buf);
                write_all_fd(*pid_wr, &buf[..len])?;
                // One byte means both maps are in place; EOF means the
                // helper failed and dropped its end.
                let mut one = [0u8; 1];
                let n = loop {
                    let n = libc::read(*proceed_rd, one.as_mut_ptr() as *mut libc::c_void, 1);
                    if n >= 0 || *libc::__errno_location() != libc::EINTR {
                        break n;
                    }
                };
                if n != 1 {
                    return Err(std::io::Error::from_raw_os_error(libc::EIO));
                }
            }
        }
        // We are namespace-uid 0 with CAP_SYS_ADMIN over the new userns
        // from here on, which every step below needs.
        *step = Step::Hostname;
        apply_uts_hostname(c.hostname.as_deref())?;
        // NetMode::None and NetMode::Loopback both get their own netns;
        // Loopback then brings lo UP via netlink so 127.0.0.1 is reachable
        // while the host network stays isolated.
        *step = Step::NetNamespace;
        if matches!(c.net, NetMode::None | NetMode::Loopback)
            && libc::unshare(libc::CLONE_NEWNET) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        // Own SysV IPC namespace in every mode: the sandbox uid maps back to
        // the caller's, so it passes the owner check on the host's segments.
        *step = Step::IpcNamespace;
        if libc::unshare(libc::CLONE_NEWIPC) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // The payload becomes PID 1, so killing PID 1 reaps the whole
        // namespace. Only PID 1 returns from here; the supervisor never does.
        *step = Step::PidNamespace;
        enter_pid_namespace(c.pid1_wr, &c.profile, c.uts.as_ref())?;
        *step = Step::Mounts;

        // Always a private mount ns, even with no binds and no pivot: /proc
        // has to be remounted to reflect the PID namespace just entered.
        if libc::unshare(libc::CLONE_NEWNS) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let null_ptr = std::ptr::null::<libc::c_char>();
        if libc::mount(
            null_ptr,
            c"/".as_ptr(),
            null_ptr,
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        // Pivot brings its own binds and procfs; the sysroot mounts are for
        // the no-pivot view only.
        if let Some(spec) = &c.pivot {
            apply_pivot_root(spec)?;
        } else {
            for m in &c.mounts {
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
            for target in &c.run_masks {
                if libc::mount(
                    c"tmpfs".as_ptr(),
                    target.as_ptr() as *const libc::c_char,
                    c"tmpfs".as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV,
                    c"mode=0755".as_ptr() as *const libc::c_void,
                ) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if libc::mount(
                c"proc".as_ptr(),
                c"/proc".as_ptr(),
                c"proc".as_ptr(),
                0,
                std::ptr::null(),
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if let Some(t) = &c.tmp_mask {
                mask_tmp(t)?;
            }
        }
        *step = Step::Loopback;
        if matches!(c.net, NetMode::Loopback) {
            netns_loopback::bring_up_lo()?;
        }
        *step = Step::WorkingDir;
        if let Some(wd) = &c.cwd_after_pivot
            && libc::chdir(wd.as_ptr() as *const libc::c_char) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        *step = Step::Landlock;
        landlock_apply::apply(&c.landlock, rule)?;
        *rule = u32::MAX;
        *step = Step::Capabilities;
        drop_capabilities()?;
        // Last point where write(2) is sure to be allowed.
        c.profile.dump_setup();
        // Before the deny and gap layers, which do not allow seccomp(2).
        *step = Step::Uname;
        if let Some(uts) = &c.uts {
            uts.install()?;
        }
        // Landlock does not check an fd that is already open, so one the
        // embedder forgot to mark CLOEXEC would reach the payload. The fds
        // setup still needs are CLOEXEC already and last until execve.
        *step = Step::InheritedFds;
        if libc::close_range(3, libc::c_uint::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_int) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        *step = Step::Seccomp;
        seccomp_apply::apply(&c.seccomp)?;
    }
    Ok(())
}

/// What the payload keeps of the full set the new userns handed it:
/// enough for fake-root installs (chown, mode bits, uid switches, file
/// caps that stay namespaced) and nothing that reaches mounts, the netns
/// or other kernel subsystems. CHOWN, DAC_OVERRIDE, FOWNER, FSETID, KILL,
/// SETGID, SETUID, SETFCAP.
const BUILD_CAPS: u64 = 1 << 0 | 1 << 1 | 1 << 3 | 1 << 4 | 1 << 5 | 1 << 6 | 1 << 7 | 1 << 31;

/// Shrink the bounding set to BUILD_CAPS and clear the inheritable set.
/// A uid-0 exec gets the bounding set as its permitted and effective sets,
/// so the payload execs with exactly BUILD_CAPS. Runs after every setup
/// step that needs CAP_SYS_ADMIN.
unsafe fn drop_capabilities() -> std::io::Result<()> {
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: libc::c_int,
    }
    #[repr(C)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    unsafe {
        for cap in 0..64u64 {
            if BUILD_CAPS & (1 << cap) != 0 {
                continue;
            }
            if libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) != 0 {
                // EINVAL: past this kernel's cap_last_cap.
                if *libc::__errno_location() == libc::EINVAL {
                    break;
                }
                return Err(std::io::Error::last_os_error());
            }
        }
        let header = CapHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let data = [
            CapData {
                effective: BUILD_CAPS as u32,
                permitted: BUILD_CAPS as u32,
                inheritable: 0,
            },
            CapData {
                effective: (BUILD_CAPS >> 32) as u32,
                permitted: (BUILD_CAPS >> 32) as u32,
                inheritable: 0,
            },
        ];
        if libc::syscall(libc::SYS_capset, &header, data.as_ptr()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Format a pid (always positive: it comes from getpid) as decimal ASCII
/// into `buf`; returns the length. Async-signal-safe.
fn format_pid_into(pid: libc::pid_t, buf: &mut [u8]) -> usize {
    let mut tmp = [0u8; 10];
    let mut n = pid as u32;
    let mut i = 0;
    loop {
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
        i += 1;
        if n == 0 {
            break;
        }
    }
    for (out, digit) in buf.iter_mut().zip(tmp[..i].iter().rev()) {
        *out = *digit;
    }
    i
}

unsafe fn write_all_fd(fd: i32, data: &[u8]) -> std::io::Result<()> {
    let mut written = 0;
    while written < data.len() {
        let r = unsafe {
            libc::write(
                fd,
                data.as_ptr().add(written) as *const libc::c_void,
                data.len() - written,
            )
        };
        if r < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if r == 0 {
            return Err(std::io::Error::from_raw_os_error(libc::EIO));
        }
        written += r as usize;
    }
    Ok(())
}

/// CLOEXEC pipe (`pipe2(O_CLOEXEC)`). Returns `(read_fd, write_fd)`.
/// CLOEXEC means the child's copies are closed automatically on
/// `exec`; pre_exec uses them before exec runs.
fn create_pipe() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let mut fds: [libc::c_int; 2] = [-1, -1];
    let r = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if r != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// A pidfd for the namespace's PID 1, from the host pid the supervisor
/// reports right after its fork. `None` if no pid arrives or PID 1 is
/// already gone; the group kill is then all there is, as before.
fn open_pid1(rd: OwnedFd, supervisor: libc::pid_t) -> Option<OwnedFd> {
    let mut pfd = libc::pollfd {
        fd: rd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    if unsafe { libc::poll(&mut pfd, 1, 1000) } != 1 {
        return None;
    }
    let mut buf = [0u8; 4];
    let n = unsafe {
        libc::read(
            rd.as_raw_fd(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    if n != 4 {
        return None;
    }
    let pid = libc::pid_t::from_ne_bytes(buf);
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return None;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) };
    // A reaped PID 1's number can be reused before pidfd_open; the pidfd
    // pins whoever holds it now, so confirm that is still our PID 1.
    (parent_pid(pid) == Some(supervisor)).then_some(fd)
}

fn parent_pid(pid: libc::pid_t) -> Option<libc::pid_t> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let fields = &stat[stat.rfind(')')? + 1..];
    fields.split_whitespace().nth(1)?.parse().ok()
}

fn read_step(rd: &OwnedFd) -> Option<[u8; 5]> {
    let mut report = [0u8; 5];
    let n = unsafe {
        libc::read(
            rd.as_raw_fd(),
            report.as_mut_ptr() as *mut libc::c_void,
            report.len(),
        )
    };
    (n == 5).then_some(report)
}

/// Name the pre_exec step behind a spawn failure. No report means setup
/// succeeded and exec itself failed (a missing program, say).
/// A parent-side pipe or socketpair failure (EMFILE, ENFILE): never
/// `Spawn`, which means the program itself could not be executed.
fn launcher_pipes(source: std::io::Error) -> Error {
    Error::SandboxSetup {
        step: "launcher pipes",
        path: None,
        source,
    }
}

fn setup_error(report: Option<[u8; 5]>, e: std::io::Error, fs_allow: &[crate::FsRule]) -> Error {
    let Some(step) = report.and_then(|r| STEPS.get(r[0] as usize).copied()) else {
        return Error::Spawn(e);
    };
    if step == Step::UserNamespace {
        return Error::UsernsSetup(e);
    }
    let rule = report
        .map(|r| u32::from_ne_bytes([r[1], r[2], r[3], r[4]]))
        .unwrap_or(u32::MAX);
    let path = fs_allow.get(rule as usize).map(|r| r.path.clone());
    Error::SandboxSetup {
        step: step.name(),
        path,
        source: e,
    }
}

/// Why the idmap helper thread gave up. `NoPid` is EOF before the child
/// sent its PID: the child failed its own setup first, so its spawn error
/// is the real one.
enum HelperFail {
    NoPid,
    Failed(Error),
}

impl From<Error> for HelperFail {
    fn from(e: Error) -> HelperFail {
        HelperFail::Failed(e)
    }
}

fn helper_failure_error(fail: HelperFail, spawn_err: Option<Error>) -> Error {
    match (fail, spawn_err) {
        (HelperFail::NoPid, Some(e)) => e,
        (HelperFail::NoPid, None) => Error::IdmapSyncPipe(std::io::Error::other(
            "child did not send PID over idmap sync pipe",
        )),
        (HelperFail::Failed(e), _) => e,
    }
}

/// Read the child's decimal-ASCII PID (no newline) from the sync pipe.
/// The child writes it in one write(2) of at most 7 bytes, well under
/// PIPE_BUF, so one read gets all of it.
fn read_child_pid(rd: OwnedFd) -> Result<libc::pid_t, HelperFail> {
    let mut buf = [0u8; 16];
    let n = loop {
        let n = unsafe {
            libc::read(
                rd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            )
        };
        if n >= 0 || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            break n;
        }
    };
    if n < 0 {
        return Err(Error::IdmapSyncPipe(std::io::Error::last_os_error()).into());
    }
    if n == 0 {
        return Err(HelperFail::NoPid);
    }
    std::str::from_utf8(&buf[..n as usize])
        .ok()
        .and_then(|s| s.trim().parse::<libc::pid_t>().ok())
        .ok_or_else(|| {
            Error::IdmapSyncPipe(std::io::Error::other(
                "PID bytes on the sync pipe are not a number",
            ))
            .into()
        })
}

/// Signal the child that uid_map / gid_map are in place. The fd stays
/// open; its owning `OwnedFd` closes it, so the child sees EOF instead
/// of hanging when the helper leaves by an error path instead.
fn wake_child(fd: i32) -> Result<(), Error> {
    let b = [1u8];
    loop {
        let r = unsafe { libc::write(fd, b.as_ptr() as *const libc::c_void, 1) };
        if r == 1 {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(Error::IdmapSyncPipe(e));
        }
    }
}

/// Verify the host has `/usr/bin/newuidmap` and `/usr/bin/newgidmap`.
/// They must be setuid-root in the standard install; we don't check
/// setuid here because `newuidmap` itself fails loudly if it lacks
/// the bit. The path is fixed (vs PATH-search) because the helper
/// must be the trusted shadow-utils binary, not whatever an
/// untrusted PATH points at.
fn ensure_idmap_helpers_available() -> Result<(), Error> {
    for tool in ["/usr/bin/newuidmap", "/usr/bin/newgidmap"] {
        if !Path::new(tool).is_file() {
            return Err(Error::NewuidmapUnavailable);
        }
    }
    Ok(())
}

/// Invoke `newuidmap` or `newgidmap` for the given child PID and
/// id-ranges. The helper validates the ranges against /etc/subuid /
/// /etc/subgid and writes the corresponding /proc/<pid>/uid_map or
/// /proc/<pid>/gid_map. Failure goes through `wrap` with captured stderr
/// so operators can see "user is not in /etc/subuid" or similar.
///
/// Waits by polling rather than reading stderr to EOF: any process forked
/// meanwhile holds a copy of the stderr pipe until it execs, and EOF would
/// wait on that stranger.
fn invoke_idmap_helper(
    program: &str,
    pid: libc::pid_t,
    ranges: &[IdRange],
    wrap: fn(String) -> Error,
) -> Result<(), Error> {
    let mut args: Vec<String> = Vec::with_capacity(1 + ranges.len() * 3);
    args.push(pid.to_string());
    for r in ranges {
        args.push(r.inside.to_string());
        args.push(r.outside.to_string());
        args.push(r.count.to_string());
    }
    let mut child = StdCommand::new(program)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| wrap(format!("spawn {program}: {e}")))?;
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() >= IDMAP_HELPER_DEADLINE => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(wrap(format!(
                    "{program} did not finish within {}s",
                    IDMAP_HELPER_DEADLINE.as_secs()
                )));
            }
            Ok(None) => thread::sleep(Duration::from_millis(1)),
            Err(e) => return Err(wrap(format!("wait {program}: {e}"))),
        }
    };
    if !status.success() {
        let mut stderr = Vec::new();
        if let Some(mut pipe) = child.stderr.take() {
            // The helper has exited, so whatever it wrote is buffered;
            // don't block on EOF (see above).
            unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
            let _ = pipe.read_to_end(&mut stderr);
        }
        let stderr = String::from_utf8_lossy(&stderr).trim().to_string();
        let detail = if stderr.is_empty() {
            format!("{program} exited with status {:?}", status.code())
        } else {
            format!("{program}: {stderr}")
        };
        return Err(wrap(detail));
    }
    Ok(())
}

unsafe fn write_proc_file(path_with_nul: &[u8], data: &[u8]) -> std::io::Result<()> {
    unsafe {
        let fd = libc::open(
            path_with_nul.as_ptr() as *const libc::c_char,
            libc::O_WRONLY | libc::O_CLOEXEC,
        );
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let r = write_all_fd(fd, data);
        libc::close(fd);
        r
    }
}

#[cfg(test)]
mod sysroot_mount_tests {
    use super::*;

    fn targets(m: &[MountSpec]) -> Vec<String> {
        m.iter()
            .map(|s| {
                std::str::from_utf8(&s.target[..s.target.len() - 1])
                    .unwrap()
                    .to_string()
            })
            .collect()
    }

    #[test]
    fn build_sysroot_mounts_skips_missing_subdirs() {
        let tmp = tempfile::tempdir().unwrap();
        // Only `usr` exists; no `etc`.
        std::fs::create_dir_all(tmp.path().join("usr")).unwrap();
        let mounts = build_sysroot_mounts(tmp.path(), None);
        assert_eq!(targets(&mounts), vec!["/usr"]);
        let target = &mounts[0].target;
        assert_eq!(*target.last().unwrap(), 0, "target must be NUL-terminated");
    }

    #[test]
    fn build_sysroot_mounts_returns_both_when_present() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("usr")).unwrap();
        std::fs::create_dir_all(tmp.path().join("etc")).unwrap();
        let mounts = build_sysroot_mounts(tmp.path(), None);
        assert_eq!(targets(&mounts), vec!["/usr", "/etc"]);
    }

    // Trigger execution against a staged tree asks for var and run as well:
    // an unbound /var sends a regenerated cache (mandb, fontconfig, the CA
    // store) to the host, and an unbound /run makes a never-booted tree look
    // like a running system.
    #[test]
    fn build_sysroot_mounts_honours_a_caller_supplied_set() {
        let tmp = tempfile::tempdir().unwrap();
        for sub in ["usr", "etc", "var", "run", "opt"] {
            std::fs::create_dir_all(tmp.path().join(sub)).unwrap();
        }
        let subs: Vec<String> = ["usr", "etc", "var", "run"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let mounts = build_sysroot_mounts(tmp.path(), Some(&subs));
        assert_eq!(targets(&mounts), vec!["/usr", "/etc", "/var", "/run"]);

        // The default set stays two entries even when var exists, so no
        // existing sysroot caller silently changes what it sees.
        let defaulted = build_sysroot_mounts(tmp.path(), None);
        assert_eq!(defaulted.len(), 2);
    }

    #[test]
    fn build_sysroot_mounts_returns_empty_when_no_subdirs_match() {
        let tmp = tempfile::tempdir().unwrap();
        // sysroot exists but contains no `usr` or `etc`.
        let mounts = build_sysroot_mounts(tmp.path(), None);
        assert!(mounts.is_empty());
    }

    #[test]
    fn build_sysroot_mounts_source_is_absolute_nul_terminated() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("usr")).unwrap();
        let mounts = build_sysroot_mounts(tmp.path(), None);
        let src = &mounts[0].source;
        assert_eq!(*src.last().unwrap(), 0);
        let src_str = std::str::from_utf8(&src[..src.len() - 1]).unwrap();
        assert!(src_str.starts_with('/'));
        assert!(src_str.ends_with("/usr"));
    }

    // The child resolves each source by path as it goes, so a bind whose
    // target is an ancestor of the sysroot has to come last or it hides every
    // later source. /var/tmp/<stage> is the obvious place to put a stage, and
    // it used to take the whole spawn down with ENOENT.
    #[test]
    fn build_sysroot_mounts_orders_a_bind_that_would_hide_the_sysroot_last() {
        let tmp = tempfile::tempdir().unwrap();
        let stage = tmp.path().join("var/tmp/stage");
        for sub in ["usr", "etc", "var", "run"] {
            std::fs::create_dir_all(stage.join(sub)).unwrap();
        }
        let subs: Vec<String> = ["usr", "etc", "var", "run"]
            .iter()
            .map(|s| s.to_string())
            .collect();

        // tmp is under /tmp here, so nothing is in the way and the declared
        // order stands.
        assert_eq!(
            targets(&build_sysroot_mounts(&stage, Some(&subs))),
            vec!["/usr", "/etc", "/var", "/run"]
        );

        // The real shape: a sysroot whose path starts with /var.
        let ordered = bind_order(
            Path::new("/var/tmp/stage"),
            vec!["usr", "etc", "var", "run"],
        );
        assert_eq!(ordered, vec!["usr", "etc", "run", "var"]);
    }
}

#[cfg(test)]
mod helper_tests {
    use super::*;

    #[test]
    fn a_child_that_never_sent_its_pid_reports_its_own_spawn_error() {
        let e = helper_failure_error(
            HelperFail::NoPid,
            Some(Error::UsernsSetup(std::io::Error::from_raw_os_error(
                libc::EPERM,
            ))),
        );
        assert!(
            matches!(&e, Error::UsernsSetup(io) if io.raw_os_error() == Some(libc::EPERM)),
            "got {e:?}"
        );
    }

    #[test]
    fn a_pid_pipe_closed_or_holding_garbage_is_refused() {
        let (rd, wr) = create_pipe().unwrap();
        drop(wr);
        assert!(matches!(read_child_pid(rd), Err(HelperFail::NoPid)));

        let (rd, wr) = create_pipe().unwrap();
        unsafe { write_all_fd(wr.as_raw_fd(), b"12x").unwrap() };
        drop(wr);
        assert!(matches!(
            read_child_pid(rd),
            Err(HelperFail::Failed(Error::IdmapSyncPipe(_)))
        ));
    }

    #[test]
    fn every_step_has_its_own_name() {
        let names: std::collections::HashSet<_> = STEPS.iter().map(|s| s.name()).collect();
        assert_eq!(names.len(), STEPS.len());
    }

    #[test]
    fn a_refused_helper_outranks_the_eio_it_caused_in_the_child() {
        let e = helper_failure_error(
            HelperFail::Failed(Error::NewuidmapFailed("refused".into())),
            Some(Error::Spawn(std::io::Error::from_raw_os_error(libc::EIO))),
        );
        assert!(matches!(e, Error::NewuidmapFailed(_)), "got {e:?}");
        let e = helper_failure_error(HelperFail::NoPid, None);
        assert!(matches!(e, Error::IdmapSyncPipe(_)), "got {e:?}");
    }

    struct InterruptOnce {
        interrupted: bool,
        data: &'static [u8],
    }

    impl Read for InterruptOnce {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            let n = self.data.len().min(buf.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    #[test]
    fn the_drainer_retries_an_interrupted_read() {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let reader = InterruptOnce {
            interrupted: false,
            data: b"after-eintr",
        };
        spawn_pipe_drainer(reader, SharedBuf(Arc::clone(&buf)))
            .join()
            .unwrap();
        assert_eq!(*buf.lock().unwrap(), b"after-eintr");
    }

    #[test]
    fn output_is_taken_even_while_an_abandoned_drainer_holds_the_buffer() {
        let buf = Arc::new(Mutex::new(b"captured".to_vec()));
        let drainer_copy = Arc::clone(&buf);
        assert_eq!(take_shared_buf(&buf), b"captured");
        drop(drainer_copy);
    }

    #[test]
    fn parent_pid_matches_getppid() {
        let me = unsafe { libc::getpid() };
        assert_eq!(parent_pid(me), Some(unsafe { libc::getppid() }));
    }

    #[test]
    fn run_is_masked_unless_a_sysroot_bind_covers_it() {
        let bind = |t: &str| MountSpec {
            source: b"/x\0".to_vec(),
            target: format!("{t}\0").into_bytes(),
        };
        let masks = |m: &[MountSpec]| -> Vec<String> {
            run_masks(m)
                .iter()
                .map(|t| String::from_utf8_lossy(&t[..t.len() - 1]).into_owned())
                .collect()
        };
        assert!(masks(&[]).contains(&"/run".to_string()));
        assert!(!masks(&[bind("/usr"), bind("/run")]).contains(&"/run".to_string()));
        assert!(!masks(&[bind("/var")]).contains(&"/var/run".to_string()));
    }

    #[test]
    fn a_spawn_failure_names_the_step_and_landlock_rule_behind_it() {
        let rules = [
            crate::FsRule::new("/usr", crate::FsAccess::RX),
            crate::FsRule::new("/gone", crate::FsAccess::RO),
        ];
        let eno = || std::io::Error::from_raw_os_error(libc::ENOENT);
        let report = |step: Step, rule: u32| {
            let mut r = [step as u8, 0, 0, 0, 0];
            r[1..].copy_from_slice(&rule.to_ne_bytes());
            Some(r)
        };
        assert!(matches!(setup_error(None, eno(), &rules), Error::Spawn(_)));
        assert!(matches!(
            setup_error(report(Step::UserNamespace, u32::MAX), eno(), &rules),
            Error::UsernsSetup(_)
        ));
        match setup_error(report(Step::Landlock, 1), eno(), &rules) {
            Error::SandboxSetup {
                step: "landlock",
                path: Some(p),
                ..
            } => assert_eq!(p, Path::new("/gone")),
            other => panic!("got {other:?}"),
        }
        match setup_error(report(Step::Mounts, u32::MAX), eno(), &rules) {
            Error::SandboxSetup {
                step: "mounts",
                path: None,
                ..
            } => {}
            other => panic!("got {other:?}"),
        }
        for (i, step) in STEPS.iter().enumerate() {
            assert_eq!(*step as usize, i);
        }
    }

    #[test]
    fn format_pid_into_writes_the_decimal_digits() {
        let mut buf = [0u8; 16];
        for pid in [1, 7, 10, 4_194_304, i32::MAX] {
            let n = format_pid_into(pid, &mut buf);
            assert_eq!(&buf[..n], pid.to_string().as_bytes());
        }
    }

    #[test]
    fn tmp_mask_rebinds_only_the_outermost_grants_under_tmp() {
        let rule = |p: &str| crate::FsRule::new(p, crate::FsAccess::RW);
        let rules = [
            rule("/usr"),
            rule("/tmp/a/b"),
            rule("/tmp/a/b/c"),
            rule("/tmp/x"),
            rule("/tmpfoo"),
        ];
        let t = tmp_mask(&[], &rules).unwrap();
        let text = |v: &[Vec<u8>]| -> Vec<String> {
            v.iter()
                .map(|b| String::from_utf8_lossy(&b[..b.len() - 1]).into_owned())
                .collect()
        };
        assert_eq!(text(&t.grants), ["/tmp/a/b", "/tmp/x"]);
        assert_eq!(text(&t.dirs), ["/tmp/a"]);
        assert_eq!(t.fds.len(), 2);

        assert!(tmp_mask(&[], &[rule("/tmp"), rule("/tmp/a")]).is_none());
        let bind = MountSpec {
            source: b"/stage/tmp\0".to_vec(),
            target: b"/tmp\0".to_vec(),
        };
        assert!(tmp_mask(&[bind], &rules).is_none());
    }
}
