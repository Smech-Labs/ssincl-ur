//! Real-kernel tests for the streaming sink entry point. These prove
//! `spawn_command_streaming` does three things `spawn_command` cannot:
//!
//! 1. delivers child output into a caller-owned sink (not the Output struct);
//! 2. delivers it *incrementally* -- a chunk that the child wrote at T=0
//!    is visible in the sink well before the child exits at T=300ms;
//! 3. survives a sink that errors mid-run without deadlocking the child.

use std::io::Write;
use std::process::Command as StdCommand;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pkg_sandbox::{
    Command, FsAccess, FsRule, IdRange, NetMode, SandboxSpec, SyscallProfile, UidMap,
    spawn_command_streaming,
};

fn root_uidmap() -> UidMap {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    UidMap {
        uid_ranges: vec![IdRange { inside: 0, outside: uid, count: 1 }],
        gid_ranges: vec![IdRange { inside: 0, outside: gid, count: 1 }],
    }
}

fn shell_spec() -> SandboxSpec {
    let mut s = SandboxSpec::deny_all("/tmp");
    s.uid_map = root_uidmap();
    s.timeout = Duration::from_secs(10);
    s.syscall_allow = SyscallProfile::Build;
    s.net = NetMode::None;
    s.fs_allow = vec![
        FsRule::new("/usr", FsAccess::RX),
        FsRule::new("/etc/ld.so.cache", FsAccess::RO),
        FsRule::new("/tmp", FsAccess::RW),
    ];
    s
}

fn userns_available() -> bool {
    StdCommand::new("/usr/bin/unshare")
        .args(["--user", "--map-root-user", "/bin/true"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

macro_rules! skip_unless_userns {
    () => {
        if !userns_available() {
            eprintln!("skipping: unprivileged userns not available on this host");
            return;
        }
    };
}

/// `Write` sink that hands every chunk to a channel along with the wall-clock
/// time it arrived. Lets a test observe the *arrival pattern* of child output,
/// which a buffered `Vec<u8>` cannot reveal.
struct ChannelSink(mpsc::Sender<(Instant, Vec<u8>)>);

impl Write for ChannelSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let _ = self.0.send((Instant::now(), buf.to_vec()));
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `Write` sink that fails every write. Tests that the drainer keeps the
/// pipe drained anyway so the child isn't blocked on a full pipe buffer.
struct AlwaysErrSink;

impl Write for AlwaysErrSink {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("sink refuses writes"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `Write` sink that funnels into a shared Vec so the test can extract it.
#[derive(Clone)]
struct SharedVec(Arc<Mutex<Vec<u8>>>);

impl SharedVec {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Vec::new())))
    }
    fn take(&self) -> Vec<u8> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

impl Write for SharedVec {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn current_user_name() -> Option<String> {
    let uid = unsafe { libc::getuid() };
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    for line in passwd.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() >= 3 && f[2] == uid.to_string() {
            return Some(f[0].to_string());
        }
    }
    None
}

fn read_first_subid(path: &str, id: u32, name: Option<&str>) -> Option<(u32, u32)> {
    for line in std::fs::read_to_string(path).ok()?.lines() {
        let mut it = line.split(':');
        let who = it.next()?;
        let start: u32 = it.next()?.parse().ok()?;
        let count: u32 = it.next()?.parse().ok()?;
        if who == id.to_string() || Some(who) == name {
            return Some((start, count));
        }
    }
    None
}

/// Two-range uid/gid map mirroring the production build sandbox (uid->0
/// plus a subuid range). `None` when this host has no subuid entry for the
/// current user, in which case the multi-range path can't be exercised.
fn multi_range_uidmap() -> Option<UidMap> {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let name = current_user_name();
    let (su_start, su_count) = read_first_subid("/etc/subuid", uid, name.as_deref())?;
    let (sg_start, sg_count) = read_first_subid("/etc/subgid", gid, name.as_deref())?;
    Some(UidMap {
        uid_ranges: vec![
            IdRange { inside: 0, outside: uid, count: 1 },
            IdRange { inside: 1, outside: su_start, count: su_count },
        ],
        gid_ranges: vec![
            IdRange { inside: 0, outside: gid, count: 1 },
            IdRange { inside: 1, outside: sg_start, count: sg_count },
        ],
    })
}

fn count_open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd").map(|d| d.count()).unwrap_or(0)
}

#[test]
fn streaming_multi_range_does_not_leak_fds() {
    // The multi-range idmap-helper path creates two coordination pipes per
    // spawn; the parent's child-side ends used to leak (raw fds, no Drop),
    // exhausting RLIMIT_NOFILE after a few hundred spawns -- which is exactly
    // what the strip pass (one spawn per ELF) triggered on glibc. Loop the
    // path and assert the fd count stays bounded.
    skip_unless_userns!();
    let Some(uidmap) = multi_range_uidmap() else {
        eprintln!("skipping: no /etc/subuid+subgid entry for current user");
        return;
    };
    let spec = |m: &UidMap| {
        let mut s = shell_spec();
        s.uid_map = m.clone();
        s
    };
    // Confirm the newuidmap/newgidmap helpers actually work here; skip
    // rather than fail where they're absent.
    if spawn_command_streaming(spec(&uidmap), Command::new("/usr/bin/true"), SharedVec::new(), SharedVec::new()).is_err() {
        eprintln!("skipping: multi-range idmap helpers unavailable");
        return;
    }

    let before = count_open_fds();
    for _ in 0..40 {
        let st = spawn_command_streaming(
            spec(&uidmap),
            Command::new("/usr/bin/true"),
            SharedVec::new(),
            SharedVec::new(),
        )
        .unwrap();
        assert!(st.success(), "multi-range /usr/bin/true failed: {st:?}");
    }
    let after = count_open_fds();
    // Pre-fix this grew ~2 fds/spawn (~80 across 40). Allow small slack for
    // runtime bookkeeping, but nothing resembling a per-spawn leak.
    assert!(
        after <= before + 8,
        "fd count grew {before} -> {after} across 40 multi-range spawns: pipe fds are leaking",
    );
}

#[test]
fn streaming_captures_full_byte_count() {
    // Round-trip equivalent of the buffered case: 300 KB through the sink.
    skip_unless_userns!();
    let stdout = SharedVec::new();
    let stderr = SharedVec::new();
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("/usr/bin/yes . | /usr/bin/head -c 300000");
    let status =
        spawn_command_streaming(shell_spec(), cmd, stdout.clone(), stderr.clone()).unwrap();
    assert!(status.success(), "/usr/bin/yes pipeline failed: {status:?}");
    let out = stdout.take();
    assert_eq!(out.len(), 300_000, "sink got {} bytes, want 300000", out.len());
    assert!(stderr.take().is_empty());
}

#[test]
fn streaming_delivers_bytes_before_child_exits() {
    // Child prints "first", sleeps 400ms, prints "second". A buffered API
    // can only see both at child exit; a streaming sink must see "first"
    // arrive well before the 400ms sleep ends.
    skip_unless_userns!();
    let (tx, rx) = mpsc::channel();
    let started = Instant::now();
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        // printf is a /bin/sh builtin in bash; sleep is a separate binary.
        .arg("printf first; /usr/bin/sleep 0.4; printf second");
    let status =
        spawn_command_streaming(shell_spec(), cmd, ChannelSink(tx), SharedVec::new()).unwrap();
    assert!(status.success(), "child failed: {status:?}");

    let mut chunks: Vec<(Duration, Vec<u8>)> = Vec::new();
    while let Ok((at, bytes)) = rx.try_recv() {
        chunks.push((at.duration_since(started), bytes));
    }
    let total: Vec<u8> = chunks.iter().flat_map(|(_, b)| b.iter().copied()).collect();
    assert_eq!(total, b"firstsecond", "got: {:?}", String::from_utf8_lossy(&total));

    // The crucial assertion: the first chunk arrived before the sleep ended.
    // Use a wide margin (250ms) so this is not flaky on slow CI: even with
    // ~200ms of fork+exec+setup jitter, the first byte must precede 400ms.
    let first_arrival = chunks.first().expect("no chunks").0;
    assert!(
        first_arrival < Duration::from_millis(350),
        "first chunk arrived at {first_arrival:?}; streaming is not actually streaming",
    );

    // And the last chunk arrived noticeably later -- proves we didn't just
    // get the whole batch at the end.
    let last_arrival = chunks.last().unwrap().0;
    assert!(
        last_arrival - first_arrival >= Duration::from_millis(200),
        "first={first_arrival:?} last={last_arrival:?}; chunks not separated in time",
    );
}

#[test]
fn streaming_survives_sink_that_errors() {
    // 200 KB through a sink that refuses every write. The child must still
    // complete cleanly -- the drainer is required to keep reading from the
    // pipe even after the sink poisons, or the child would block on a full
    // pipe buffer (~64 KiB) and we'd deadlock against our wait loop until
    // the spec timeout fires.
    skip_unless_userns!();
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("/usr/bin/yes . | /usr/bin/head -c 200000");
    let started = Instant::now();
    let status = spawn_command_streaming(shell_spec(), cmd, AlwaysErrSink, SharedVec::new())
        .expect("spawn_command_streaming should not error on sink failure");
    let elapsed = started.elapsed();

    assert!(status.success(), "child should exit cleanly: {status:?}");
    assert!(
        !status.timed_out,
        "child must not be SIGKILLed by timeout when sink fails -- drainer is supposed to drain",
    );
    // Sanity: this took well under the 10s timeout. Generous so CI noise
    // doesn't flake it; on a healthy host it finishes in ~50ms.
    assert!(
        elapsed < Duration::from_secs(3),
        "child took {elapsed:?} -- drainer probably blocked the pipe",
    );
}
