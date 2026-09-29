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

use crate::{Error, IdRange, NetMode, SandboxSpec, landlock_apply, netns_loopback, seccomp_apply};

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
    let needs_helpers =
        spec.uid_map.uid_ranges.len() > 1 || spec.uid_map.gid_ranges.len() > 1;
    if needs_helpers {
        ensure_idmap_helpers_available()?;
    }

    let uid_map_bytes = format_idmap(&spec.uid_map.uid_ranges).into_bytes();
    let gid_map_bytes = format_idmap(&spec.uid_map.gid_ranges).into_bytes();
    // Resolve fs rules to raw landlock flags + NUL-terminated paths in the
    // parent; the child's pre_exec builds the ruleset with syscalls only, so
    // no allocation crosses the fork (run.rs async-signal-safety invariant).
    let landlock_plan = landlock_apply::plan(&spec.fs_allow);
    let net_mode = spec.net;
    // Raw hostname bytes (no NUL: sethostname takes an explicit length),
    // pre-allocated before fork so pre_exec stays async-signal-safe.
    let hostname_bytes: Option<Vec<u8>> = spec.hostname.as_ref().map(|h| h.as_bytes().to_vec());
    let seccomp_bpf = seccomp_apply::compile(&spec.syscall_allow, spec.seccomp_deny_action)?;
    // Build sysroot bind-mount specs in the parent (allocation-
    // friendly context). pre_exec runs in async-signal-safe context
    // and consumes these as already-null-terminated bytes.
    let mounts: Vec<MountSpec> = match &spec.sysroot {
        Some(root) => build_sysroot_mounts(root, spec.sysroot_binds.as_deref()),
        None => Vec::new(),
    };

    // When work_dir is set, the child pivot_roots into a tmpfs
    // root we build inside its namespace. The scratch tempdir
    // lives under spec.scratch_base and stays alive until this fn
    // returns; the child's tmpfs mount over it keeps the inode
    // pinned while the build runs.
    let (pivot, _scratch_keepalive) = match &spec.work_dir {
        Some(wd) => {
            let (p, td) = build_pivot_root_spec(
                wd,
                spec.sysroot.as_deref(),
                spec.scratch_base.as_deref(),
            )?;
            (Some(p), Some(td))
        }
        None => (None, None),
    };

    let mut std_cmd = StdCommand::new(&cmd.program);
    std_cmd.args(&cmd.args);
    // When pivot is set, the working_dir is interpreted in the
    // post-pivot view (`/build` etc.) which doesn't yet exist on
    // the host. Defer chdir into pre_exec where it runs after the
    // pivot is in place; otherwise apply it the legacy way (the
    // kernel's chdir happens after pre_exec in any case, but
    // setting it via Command lets stdlib check the path string).
    // Per-command cwd overrides the sandbox default. The override
    // is interpreted in the sandbox view, so it composes the same
    // way under pivot vs no-pivot.
    let effective_cwd: &Path = cmd.cwd.as_deref().unwrap_or(&spec.working_dir);
    let working_dir_for_pivot: Option<Vec<u8>> = if pivot.is_some() {
        Some({
            let mut v = effective_cwd.as_os_str().as_encoded_bytes().to_vec();
            v.push(0);
            v
        })
    } else {
        std_cmd.current_dir(effective_cwd);
        None
    };
    std_cmd.env_clear();
    for (k, v) in &spec.env {
        std_cmd.env(k, v);
    }
    std_cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // Multi-range needs parent-coordinated newuidmap/newgidmap. The
    // child unshares CLONE_NEWUSER, writes setgroups=deny, sends its
    // PID to the parent over pid_pipe, then blocks reading from
    // proceed_pipe. A helper thread in the parent does the helper
    // invocation and writes the signal. Single-range skips all of
    // this and writes uid_map / gid_map from the child directly.
    // The parent's copies of the child-side pipe ends (pid_wr, proceed_rd)
    // stay owned here and drop right after spawn, so read_child_pid sees EOF
    // if the child dies before writing and no spawn leaks them.
    let _multi_range_guard =
        needs_helpers.then(|| MULTI_RANGE_LOCK.lock().unwrap_or_else(|e| e.into_inner()));
    let mut parent_child_ends: Vec<OwnedFd> = Vec::new();
    let helper_handle = if needs_helpers {
        let (pid_rd, pid_wr) = create_pipe()?;
        let (proceed_rd, proceed_wr) = create_pipe()?;
        let pid_wr_for_child = pid_wr.as_raw_fd();
        let proceed_rd_for_child = proceed_rd.as_raw_fd();
        // The fork hands the child a copy of *both* ends of both pipes. Its
        // own copy of proceed_wr would keep the proceed pipe from ever
        // reaching EOF -- the child would be holding open the end it is
        // waiting on, so a failed helper wedges it forever. Close the two
        // ends the child has no use for before it blocks.
        let child_closes = [pid_rd.as_raw_fd(), proceed_wr.as_raw_fd()];
        parent_child_ends.push(pid_wr);
        parent_child_ends.push(proceed_rd);
        let uid_ranges = spec.uid_map.uid_ranges.clone();
        let gid_ranges = spec.uid_map.gid_ranges.clone();
        let helper = thread::spawn(move || -> Result<(), HelperFail> {
            // proceed_wr is owned here so it closes on every exit path, panics
            // included: the child reads EOF as "the helper failed" and bails.
            let pid = read_child_pid(pid_rd)?;
            invoke_idmap_helper("/usr/bin/newuidmap", pid, &uid_ranges, Error::NewuidmapFailed)?;
            invoke_idmap_helper("/usr/bin/newgidmap", pid, &gid_ranges, Error::NewgidmapFailed)?;
            wake_child(proceed_wr.as_raw_fd())?;
            Ok(())
        });
        // pre_exec captures child-side pipe ends.
        unsafe {
            let wd_after_pivot = working_dir_for_pivot.clone();
            let hn = hostname_bytes.clone();
            std_cmd.pre_exec(move || {
                for fd in child_closes {
                    libc::close(fd);
                }
                new_process_group()?;
                multi_range_setup_namespaces(
                    pid_wr_for_child,
                    proceed_rd_for_child,
                    net_mode,
                    &mounts,
                    pivot.as_ref(),
                    hn.as_deref(),
                )?;
                if let Some(ref wd) = wd_after_pivot {
                    if libc::chdir(wd.as_ptr() as *const libc::c_char) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                landlock_apply::apply(&landlock_plan)?;
                seccomp_apply::apply(&seccomp_bpf)?;
                Ok(())
            });
        }
        Some(helper)
    } else {
        unsafe {
            let wd_after_pivot = working_dir_for_pivot.clone();
            let hn = hostname_bytes.clone();
            std_cmd.pre_exec(move || {
                new_process_group()?;
                setup_namespaces(
                    &uid_map_bytes,
                    &gid_map_bytes,
                    net_mode,
                    &mounts,
                    pivot.as_ref(),
                    hn.as_deref(),
                )?;
                if let Some(ref wd) = wd_after_pivot {
                    if libc::chdir(wd.as_ptr() as *const libc::c_char) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                landlock_apply::apply(&landlock_plan)?;
                seccomp_apply::apply(&seccomp_bpf)?;
                Ok(())
            });
        }
        None
    };

    let spawn_result = std_cmd.spawn();
    drop(parent_child_ends);
    // The helper may still be blocked on a pipe whether spawn succeeded or
    // failed, so always join it before deciding which error to report.
    let helper_fail = match helper_handle.map(|h| h.join()) {
        None | Some(Ok(Ok(()))) => None,
        Some(Ok(Err(f))) => Some(f),
        Some(Err(_)) => Some(HelperFail::Failed(Error::IdmapSyncPipe(std::io::Error::other(
            "idmap helper thread panicked",
        )))),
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
    let mut child = spawn_result.map_err(Error::Spawn)?;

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
    // pre_exec); the payload runs as PID 1 of a PID namespace nested under it
    // and inherits that group. Signaling the negative pid reaches both, and
    // killing PID 1 makes the kernel reap the entire namespace -- so a
    // descendant that detached with setsid can no longer outlive the kill.
    let pgid = child.id() as libc::pid_t;
    let start = Instant::now();
    let (status, timed_out) = loop {
        if let Some(status) = child.try_wait().map_err(Error::Wait)? {
            break (status, false);
        }
        if start.elapsed() >= spec.timeout {
            // Kill the whole group, not just the leader: a test harness
            // (perl's runtests, less's lesstest) spawns children that would
            // otherwise survive and keep the output pipe open.
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
            let status = child.wait().map_err(Error::Wait)?;
            break (status, true);
        }
        thread::sleep(Duration::from_millis(20));
    };

    // Belt-and-suspenders sweep of the group after the supervisor is reaped.
    // Normally redundant now: the supervisor only exits once PID 1 (and thus
    // the whole namespace) is gone. Kept as a cheap backstop against the tiny
    // fork/prctl window where a supervisor could die before PID 1 armed its
    // parent-death signal.
    unsafe {
        libc::kill(-pgid, libc::SIGKILL);
    }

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
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    })
}

/// Join a pipe-drainer, but never block longer than `grace` once the
/// process group has been killed. The drainers normally end the instant the
/// last pipe write-end closes; a descendant that escaped the group (setsid)
/// could keep it open indefinitely, so after the grace we abandon the thread
/// -- it exits on its own when the pipe finally closes -- rather than let it
/// wedge the caller. Captured output read so far is unaffected.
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

/// Put the freshly forked child into its own process group (as leader), so
/// the timeout / cleanup path can SIGKILL the entire test-spawned tree via
/// killpg. Without a PID namespace, orphaned grandchildren otherwise survive
/// and keep the stdout/stderr pipe open. Runs in the child between fork and
/// exec, so it must be async-signal-safe.
fn new_process_group() -> std::io::Result<()> {
    // SAFETY: setpgid is async-signal-safe; we are in the pre-exec child.
    if unsafe { libc::setpgid(0, 0) } != 0 {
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
    etc_source: Vec<u8>,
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
}

fn nul_path(p: &Path) -> Vec<u8> {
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
        Some(sr) => (nul_path(&sr.join("usr")), nul_path(&sr.join("etc"))),
        None => (b"/usr\0".to_vec(), b"/etc\0".to_vec()),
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
            let target = format!("usr/{sub}");
            let mut target_bytes = target.into_bytes();
            target_bytes.push(0);
            usrmerge_links.push((nul_join(sub), target_bytes));
        }
    }

    let spec = PivotRootSpec {
        scratch: nul_path(scratch_path),
        usr_target: nul_join("usr"),
        etc_target: nul_join("etc"),
        dev_target: nul_join("dev"),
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
        let dev_source = c"/dev".as_ptr();
        let proc_fs = c"proc".as_ptr();
        let slash = c"/".as_ptr();
        let oldroot_after_pivot = c"/oldroot".as_ptr();

        let do_mount = |source: *const libc::c_char,
                        target: *const libc::c_char,
                        fstype: *const libc::c_char,
                        flags: libc::c_ulong|
         -> std::io::Result<()> {
            if libc::mount(source, target, fstype, flags, std::ptr::null()) != 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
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

        // 3. Bind-mount host (or sysroot) /usr, /etc, /dev into
        //    the new root. /dev comes from the host: pkg-sandbox
        //    relies on landlock to restrict per-phase /dev access
        //    rather than carving a custom devtmpfs (which would
        //    need device nodes the userns child can't create).
        do_mount(
            spec.usr_source.as_ptr() as *const _,
            spec.usr_target.as_ptr() as *const _,
            null_ptr,
            libc::MS_BIND | libc::MS_REC,
        )?;
        do_mount(
            spec.etc_source.as_ptr() as *const _,
            spec.etc_target.as_ptr() as *const _,
            null_ptr,
            libc::MS_BIND | libc::MS_REC,
        )?;
        do_mount(
            dev_source,
            spec.dev_target.as_ptr() as *const _,
            null_ptr,
            libc::MS_BIND | libc::MS_REC,
        )?;

        // 4. Fresh procfs reflecting our PID namespace. We are PID 1 in it
        //    and hold CAP_SYS_ADMIN over the owning userns, so mount("proc",
        //    ...) is now permitted -- and gives /proc/<pid> consistent with
        //    the namespace's PIDs instead of leaking the host's. Plus a fresh
        //    tmpfs at /tmp.
        do_mount(
            proc_fs,
            spec.proc_target.as_ptr() as *const _,
            proc_fs,
            0,
        )?;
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
    let mut owned: Vec<&str> = match subs {
        Some(list) => list.iter().map(|s| s.as_str()).collect(),
        None => DEFAULT_SUBS.to_vec(),
    };
    // Stable sort: only the at-most-one blocking entry moves.
    owned.sort_by_key(|sub| sysroot.starts_with(Path::new("/").join(sub)));

    let mut out = Vec::new();
    for sub in owned {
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
unsafe fn enter_pid_namespace() -> std::io::Result<()> {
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
        supervise_pid1_and_exit(pid);
    }
}

/// Reap the namespace's PID 1 and `_exit` mirroring its status, so the
/// launcher's `wait(2)` on this supervisor observes the payload's real
/// outcome (a killing signal is re-raised; otherwise the exit code is
/// propagated). Never returns. Async-signal-safe: only libc syscalls, no
/// allocations.
unsafe fn supervise_pid1_and_exit(pid1: libc::pid_t) -> ! {
    unsafe {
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
        // We need no fd ourselves: the wait/mirror path below is pure
        // syscalls.
        libc::close_range(0, libc::c_uint::MAX, 0);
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
            let no_core = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            libc::setrlimit(libc::RLIMIT_CORE, &no_core);
            libc::signal(sig, libc::SIG_DFL);
            libc::raise(sig);
            libc::_exit(128 + sig);
        }
        libc::_exit(libc::WEXITSTATUS(status));
    }
}

fn setup_namespaces(
    uid_map: &[u8],
    gid_map: &[u8],
    net: NetMode,
    mounts: &[MountSpec],
    pivot: Option<&PivotRootSpec>,
    hostname: Option<&[u8]>,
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
        // Canonical hostname: needs CAP_SYS_ADMIN, which the userns
        // above just granted. Do it before NEWNET/NEWNS so failures
        // surface early.
        apply_uts_hostname(hostname)?;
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
        // Enter a fresh PID namespace before touching mounts. The payload
        // becomes PID 1, so killing PID 1 reaps the whole namespace and no
        // descendant can escape teardown by detaching with setsid. Only
        // PID 1 returns from here; the supervisor parent never does.
        enter_pid_namespace()?;

        // Mount namespace. Always taken now: even with no sysroot binds and
        // no pivot we need a private mount ns to remount /proc so /proc/<pid>
        // reflects the PID namespace we just entered. Pivot subsumes the
        // legacy sysroot bind layout (its own host->new_root binds and its
        // own procfs); when pivot is set we ignore the legacy `mounts` list.
        if libc::unshare(libc::CLONE_NEWNS) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // Make / private (recursively) so subsequent bind-mounts
        // don't propagate to the host. MS_REC|MS_PRIVATE on /.
        let slash = c"/".as_ptr();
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

        if let Some(spec) = pivot {
            apply_pivot_root(spec)?;
        } else {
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
            // Fresh procfs over the host /proc mountpoint so /proc/<pid>
            // matches this namespace's PIDs (the pivot path mounts its own
            // procfs inside the new root instead).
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
        }
    }
    if matches!(net, NetMode::Loopback) {
        netns_loopback::bring_up_lo()?;
    }
    Ok(())
}

/// `pre_exec` variant for the multi-range path. Same shape as
/// `setup_namespaces` except the uid_map / gid_map writes happen
/// in the parent (via `newuidmap` / `newgidmap`) rather than from
/// the child. The child waits at the read end of `proceed_rd`
/// until the parent's helper thread writes one byte, signalling
/// that both maps are in place.
///
/// Async-signal-safe context: only libc syscalls, no allocations.
unsafe fn multi_range_setup_namespaces(
    pid_wr: i32,
    proceed_rd: i32,
    net: NetMode,
    mounts: &[MountSpec],
    pivot: Option<&PivotRootSpec>,
    hostname: Option<&[u8]>,
) -> std::io::Result<()> {
    unsafe {
        if libc::unshare(libc::CLONE_NEWUSER) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // setgroups must be denied before gid_map is written. The
        // parent will write gid_map next via newgidmap, so this
        // ordering still applies.
        write_proc_file(b"/proc/self/setgroups\0", b"deny")?;

        // Send our PID to the parent. Use a tiny stack buffer; the
        // kernel's pid_max is 4194304 (7 digits) at most.
        let pid = libc::getpid();
        let mut buf = [0u8; 16];
        let len = format_pid_into(pid, &mut buf);
        write_all_fd(pid_wr, &buf[..len])?;
        // Don't close pid_wr here -- it's CLOEXEC, exec will. (We
        // can't safely call libc::close in pre_exec without risking
        // a double-close if the runtime also touches the fd. Letting
        // exec/CLOEXEC do the cleanup is the safe path.)

        // Block until the parent finishes newuidmap/newgidmap. A
        // successful one-byte read signals proceed; 0 bytes (EOF)
        // means the helper failed and dropped its write end, in
        // which case we bail with EIO.
        let mut one = [0u8; 1];
        let n = libc::read(
            proceed_rd,
            one.as_mut_ptr() as *mut libc::c_void,
            1,
        );
        if n != 1 {
            return Err(std::io::Error::from_raw_os_error(libc::EIO));
        }
        // At this point the kernel has written uid_map and gid_map
        // for this PID. We're now namespace-uid 0.

        // Canonical hostname (CAP_SYS_ADMIN from the userns we hold).
        apply_uts_hostname(hostname)?;

        // Network namespace + mounts -- identical to single-range path.
        if matches!(net, NetMode::None | NetMode::Loopback)
            && libc::unshare(libc::CLONE_NEWNET) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        // Enter a fresh PID namespace before touching mounts (see the
        // single-range path): the payload becomes PID 1, teardown reaps the
        // whole namespace, and only PID 1 returns from here.
        enter_pid_namespace()?;

        // Always take a private mount ns so /proc can be remounted to reflect
        // the PID namespace; the pivot path brings its own procfs.
        if libc::unshare(libc::CLONE_NEWNS) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let slash = c"/".as_ptr();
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
        if let Some(spec) = pivot {
            apply_pivot_root(spec)?;
        } else {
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
            // Fresh procfs over the host /proc mountpoint so /proc/<pid>
            // matches this namespace's PIDs.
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
        }
    }
    if matches!(net, NetMode::Loopback) {
        netns_loopback::bring_up_lo()?;
    }
    Ok(())
}

/// Format a pid as decimal-ASCII into the supplied buffer; returns
/// the number of bytes written. Async-signal-safe.
fn format_pid_into(pid: libc::pid_t, buf: &mut [u8]) -> usize {
    if pid == 0 {
        buf[0] = b'0';
        return 1;
    }
    let mut tmp = [0u8; 16];
    let mut n = pid as i64;
    let neg = n < 0;
    if neg {
        n = -n;
    }
    let mut i = 0;
    while n > 0 {
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
        i += 1;
    }
    let mut out = 0;
    if neg {
        buf[out] = b'-';
        out += 1;
    }
    while i > 0 {
        i -= 1;
        buf[out] = tmp[i];
        out += 1;
    }
    out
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
            return Err(std::io::Error::other("short write to idmap sync pipe"));
        }
        written += r as usize;
    }
    Ok(())
}

/// CLOEXEC pipe (`pipe2(O_CLOEXEC)`). Returns `(read_fd, write_fd)`.
/// CLOEXEC means the child's copies are closed automatically on
/// `exec`; pre_exec uses them before exec runs.
fn create_pipe() -> Result<(OwnedFd, OwnedFd), Error> {
    let mut fds: [libc::c_int; 2] = [-1, -1];
    let r = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if r != 0 {
        return Err(Error::IdmapSyncPipe(std::io::Error::last_os_error()));
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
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

fn helper_failure_error(fail: HelperFail, spawn_err: Option<std::io::Error>) -> Error {
    match (fail, spawn_err) {
        (HelperFail::NoPid, Some(e)) => Error::Spawn(e),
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
        let n = unsafe { libc::read(rd.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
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
            Error::IdmapSyncPipe(std::io::Error::other("PID bytes on the sync pipe are not a number"))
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

#[cfg(test)]
mod sysroot_mount_tests {
    use super::*;

    fn targets(m: &[MountSpec]) -> Vec<String> {
        m.iter()
            .map(|s| std::str::from_utf8(&s.target[..s.target.len() - 1]).unwrap().to_string())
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
        let subs: Vec<String> =
            ["usr", "etc", "var", "run"].iter().map(|s| s.to_string()).collect();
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
        let subs: Vec<String> =
            ["usr", "etc", "var", "run"].iter().map(|s| s.to_string()).collect();

        // tmp is under /tmp here, so nothing is in the way and the declared
        // order stands.
        assert_eq!(
            targets(&build_sysroot_mounts(&stage, Some(&subs))),
            vec!["/usr", "/etc", "/var", "/run"]
        );

        // Force the real shape: a sysroot whose path starts with /var.
        let as_var = Path::new("/var/tmp/stage");
        let ordered = {
            let mut owned: Vec<&str> = subs.iter().map(|s| s.as_str()).collect();
            owned.sort_by_key(|sub| as_var.starts_with(Path::new("/").join(sub)));
            owned
        };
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
            Some(std::io::Error::from_raw_os_error(libc::EPERM)),
        );
        assert!(
            matches!(&e, Error::Spawn(io) if io.raw_os_error() == Some(libc::EPERM)),
            "got {e:?}"
        );
    }

    #[test]
    fn a_refused_helper_outranks_the_eio_it_caused_in_the_child() {
        let e = helper_failure_error(
            HelperFail::Failed(Error::NewuidmapFailed("refused".into())),
            Some(std::io::Error::from_raw_os_error(libc::EIO)),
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
        let reader = InterruptOnce { interrupted: false, data: b"after-eintr" };
        spawn_pipe_drainer(reader, SharedBuf(Arc::clone(&buf))).join().unwrap();
        assert_eq!(*buf.lock().unwrap(), b"after-eintr");
    }
}
