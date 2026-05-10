//! Real-kernel launcher tests. These actually clone, unshare, and exec.
//! They require unprivileged userns to be enabled on the host -- if it
//! isn't, the userns probe at the top of each test marks the test passed
//! with a printed warning rather than failing CI on environments where
//! the property under test is unreachable.

use std::path::PathBuf;
use std::process::Command as StdCommand;
use std::time::Duration;

use pkg_sandbox::{
    Command, Error, ExitStatus, FsAccess, FsRule, IdRange, NetMode, SandboxSpec, UidMap,
    spawn_command,
};

fn root_uidmap() -> UidMap {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    UidMap {
        uid_ranges: vec![IdRange {
            inside: 0,
            outside: uid,
            count: 1,
        }],
        gid_ranges: vec![IdRange {
            inside: 0,
            outside: gid,
            count: 1,
        }],
    }
}

fn launchable(working_dir: &str) -> SandboxSpec {
    let mut s = SandboxSpec::deny_all(working_dir);
    s.uid_map = root_uidmap();
    s.timeout = Duration::from_secs(10);
    // Minimum allow set to exec a dynamically-linked Fedora binary under
    // landlock. Slice-3 tests cover the rule semantics; this helper just
    // makes the launcher tests bootable.
    s.fs_allow = vec![
        FsRule::new("/usr", FsAccess::RX),
        FsRule::new("/etc/ld.so.cache", FsAccess::RO),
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

#[test]
fn run_true_exits_zero() {
    skip_unless_userns!();
    let spec = launchable("/tmp");
    let cmd = Command::new("/bin/true");
    let s: ExitStatus = spawn_command(spec, cmd).unwrap();
    assert!(s.success());
    assert_eq!(s.code, Some(0));
    assert!(!s.timed_out);
}

#[test]
fn run_false_exits_nonzero() {
    skip_unless_userns!();
    let spec = launchable("/tmp");
    let cmd = Command::new("/bin/false");
    let s = spawn_command(spec, cmd).unwrap();
    assert!(!s.success());
    assert_eq!(s.code, Some(1));
}

#[test]
fn run_shell_with_explicit_exit_code() {
    skip_unless_userns!();
    let spec = launchable("/tmp");
    let cmd = Command::new("/bin/sh").arg("-c").arg("exit 42");
    let s = spawn_command(spec, cmd).unwrap();
    assert_eq!(s.code, Some(42));
}

#[test]
fn userns_root_mapping_makes_id_zero_inside() {
    // Inside the new userns, our outside uid maps to inside uid 0. Verify
    // by running `sh -c '[ "$(id -u)" = "0" ]'`: exits 0 on success.
    skip_unless_userns!();
    let spec = launchable("/tmp");
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"[ "$(id -u)" = "0" ] && [ "$(id -g)" = "0" ]"#);
    let s = spawn_command(spec, cmd).unwrap();
    assert!(s.success(), "uid/gid not mapped to root inside userns: {s:?}");
}

#[test]
fn timeout_kills_overrunning_child() {
    skip_unless_userns!();
    let mut spec = launchable("/tmp");
    spec.timeout = Duration::from_millis(200);
    let cmd = Command::new("/bin/sh").arg("-c").arg("sleep 5");
    let started = std::time::Instant::now();
    let s = spawn_command(spec, cmd).unwrap();
    let elapsed = started.elapsed();
    assert!(s.timed_out, "expected timed_out, got {s:?}");
    assert!(
        elapsed < Duration::from_secs(2),
        "child not killed promptly: elapsed = {elapsed:?}"
    );
    assert_eq!(s.signal, Some(libc::SIGKILL));
}

#[test]
fn nonexistent_program_is_a_spawn_error() {
    skip_unless_userns!();
    let spec = launchable("/tmp");
    let cmd = Command::new("/nope/not/here/binary");
    let err = spawn_command(spec, cmd).unwrap_err();
    match err {
        Error::Spawn(_) => {}
        other => panic!("expected Spawn error, got {other:?}"),
    }
}

#[test]
fn invalid_spec_is_rejected_before_any_fork() {
    // Set an invalid working_dir; spawn_command must fail at validate
    // without spawning anything.
    let mut spec = launchable("/tmp");
    spec.working_dir = PathBuf::from("relative/path");
    let cmd = Command::new("/bin/true");
    let err = spawn_command(spec, cmd).unwrap_err();
    matches!(err, Error::RelativePath(_))
        .then_some(())
        .expect("expected RelativePath validation error");
}

#[test]
fn multi_range_uid_map_is_rejected_by_unprivileged_launcher() {
    skip_unless_userns!();
    let mut spec = launchable("/tmp");
    spec.uid_map.uid_ranges.push(IdRange {
        inside: 1,
        outside: 100000,
        count: 65535,
    });
    let cmd = Command::new("/bin/true");
    let err = spawn_command(spec, cmd).unwrap_err();
    matches!(err, Error::MultiRangeMapUnsupported)
        .then_some(())
        .expect("expected MultiRangeMapUnsupported");
}

#[test]
fn netmode_loopback_is_rejected_until_supported() {
    // Rejection happens in the parent before any fork, so no userns probe.
    let mut spec = launchable("/tmp");
    spec.net = NetMode::Loopback;
    let cmd = Command::new("/bin/true");
    let err = spawn_command(spec, cmd).unwrap_err();
    match err {
        Error::NetModeNotSupported(NetMode::Loopback) => {}
        other => panic!("expected NetModeNotSupported(Loopback), got {other:?}"),
    }
}

#[test]
fn netmode_none_unshares_network_namespace() {
    skip_unless_userns!();
    // Parent's net ns identifier looks like "net:[4026531992]". After
    // CLONE_NEWNET the child's symlink target must differ.
    let parent_link = std::fs::read_link("/proc/self/ns/net")
        .unwrap()
        .to_string_lossy()
        .into_owned();

    let mut spec = launchable("/tmp");
    spec.net = NetMode::None;
    spec.fs_allow.push(FsRule::new("/proc", FsAccess::RO));
    spec.env.push(("PARENT_NET_NS".into(), parent_link));
    let cmd = Command::new("/bin/sh").arg("-c").arg(
        r#"child=$(/usr/bin/readlink /proc/self/ns/net); [ "$child" != "$PARENT_NET_NS" ]"#,
    );
    let s = spawn_command(spec, cmd).unwrap();
    assert!(s.success(), "child net ns matched parent: {s:?}");
}

#[test]
fn netmode_none_has_empty_route_table() {
    // In a fresh netns with `lo` still DOWN, /proc/net/route emits zero
    // bytes (no header, no entries). On the host it has many entries.
    // >0 lines means the host's table leaked in -- i.e. CLONE_NEWNET
    // did not happen.
    skip_unless_userns!();
    let mut spec = launchable("/tmp");
    spec.net = NetMode::None;
    spec.fs_allow.push(FsRule::new("/proc", FsAccess::RO));
    let cmd = Command::new("/bin/sh").arg("-c").arg(
        r#"lines=$(/usr/bin/wc -l < /proc/net/route); [ "$lines" = "0" ]"#,
    );
    let s = spawn_command(spec, cmd).unwrap();
    assert!(
        s.success(),
        "/proc/net/route was not the empty table of a fresh netns: {s:?}"
    );
}

#[test]
fn env_clear_means_inherited_env_does_not_leak() {
    // Set a uniquely named env var in the parent; verify it is NOT seen
    // by the child, since spec.env is empty and env_clear is implicit.
    skip_unless_userns!();
    let probe = "PKG_SANDBOX_LAUNCHER_LEAK_PROBE_47";
    unsafe {
        std::env::set_var(probe, "1");
    }
    let spec = launchable("/tmp");
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg(format!(r#"[ -z "${probe}" ]"#));
    let s = spawn_command(spec, cmd).unwrap();
    assert!(s.success(), "env leaked into sandbox: {s:?}");
}
