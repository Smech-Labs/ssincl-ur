//! Real-kernel launcher tests. These actually clone, unshare, and exec.
//! They require unprivileged userns to be enabled on the host -- if it
//! isn't, the userns probe at the top of each test marks the test passed
//! with a printed warning rather than failing CI on environments where
//! the property under test is unreachable.

use std::path::PathBuf;
use std::process::Command as StdCommand;
use std::time::Duration;

use pkg_sandbox::{
    Command, Error, FsAccess, FsRule, IdRange, NetMode, Output, SandboxSpec, SyscallProfile,
    UidMap, spawn_command,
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
    let o: Output = spawn_command(spec, cmd).unwrap();
    assert!(o.success());
    assert_eq!(o.status.code, Some(0));
    assert!(!o.status.timed_out);
}

#[test]
fn run_false_exits_nonzero() {
    skip_unless_userns!();
    let spec = launchable("/tmp");
    let cmd = Command::new("/bin/false");
    let o = spawn_command(spec, cmd).unwrap();
    assert!(!o.success());
    assert_eq!(o.status.code, Some(1));
}

#[test]
fn run_shell_with_explicit_exit_code() {
    skip_unless_userns!();
    let spec = launchable("/tmp");
    let cmd = Command::new("/bin/sh").arg("-c").arg("exit 42");
    let o = spawn_command(spec, cmd).unwrap();
    assert_eq!(o.status.code, Some(42));
}

#[test]
fn userns_root_mapping_makes_id_zero_inside() {
    // Inside the new userns, our outside uid maps to inside uid 0. Verify
    // by running `sh -c '[ "$(id -u)" = "0" ]'`: exits 0 on success.
    skip_unless_userns!();
    let mut spec = launchable("/tmp");
    spec.syscall_allow = SyscallProfile::Build;
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"[ "$(id -u)" = "0" ] && [ "$(id -g)" = "0" ]"#);
    let o = spawn_command(spec, cmd).unwrap();
    assert!(o.success(), "uid/gid not mapped to root inside userns: {o:?}");
}

#[test]
fn timeout_kills_overrunning_child() {
    skip_unless_userns!();
    let mut spec = launchable("/tmp");
    spec.timeout = Duration::from_millis(200);
    let cmd = Command::new("/bin/sh").arg("-c").arg("sleep 5");
    let started = std::time::Instant::now();
    let o = spawn_command(spec, cmd).unwrap();
    let elapsed = started.elapsed();
    assert!(o.status.timed_out, "expected timed_out, got {o:?}");
    assert!(
        elapsed < Duration::from_secs(2),
        "child not killed promptly: elapsed = {elapsed:?}"
    );
    assert_eq!(o.status.signal, Some(libc::SIGKILL));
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
fn multi_range_gid_map_alone_is_rejected_by_unprivileged_launcher() {
    // Mirrors multi_range_uid_map_is_rejected. The launcher's
    // MultiRangeMapUnsupported gate is an OR over uid and gid ranges; a
    // multi-range gid_map with a single-range uid_map must hit the same
    // error. Without this test, a mutation that breaks only the gid_ranges
    // half of the OR is indistinguishable from correct code.
    skip_unless_userns!();
    let mut spec = launchable("/tmp");
    spec.uid_map.gid_ranges.push(IdRange {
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
fn netmode_loopback_brings_lo_up_inside_netns() {
    skip_unless_userns!();
    // /sys/class/net/lo/flags is per-netns; we get the *sandbox's* lo.
    // IFF_UP is bit 0. Read flags as hex and assert (flags & 1) == 1.
    let mut spec = launchable("/tmp");
    spec.net = NetMode::Loopback;
    spec.syscall_allow = SyscallProfile::Build;
    spec.fs_allow.push(FsRule::new("/sys", FsAccess::RO));
    let cmd = Command::new("/bin/sh").arg("-c").arg(
        r#"flags=$(/usr/bin/cat /sys/class/net/lo/flags); /usr/bin/test $((flags & 1)) -eq 1"#,
    );
    let o = spawn_command(spec, cmd).unwrap();
    assert!(o.success(), "lo IFF_UP not set after NetMode::Loopback: {o:?}");
}

#[test]
fn netmode_loopback_makes_127_0_0_1_reachable() {
    skip_unless_userns!();
    // With lo UP, the kernel auto-installs 127.0.0.0/8 in the local
    // table. Connecting to a closed local port returns ECONNREFUSED,
    // whereas under NetMode::None it would be ENETUNREACH.
    let mut spec = launchable("/tmp");
    spec.net = NetMode::Loopback;
    spec.syscall_allow = SyscallProfile::Build;
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"{ exec 3<>/dev/tcp/127.0.0.1/1; } 2>&1; true"#);
    let o = spawn_command(spec, cmd).unwrap();
    let s = String::from_utf8_lossy(&o.stdout);
    assert!(
        s.contains("Connection refused"),
        "expected lo to be reachable (Connection refused), got: {s:?}",
    );
}

#[test]
fn netmode_loopback_does_not_grant_external_reachability() {
    skip_unless_userns!();
    // Even with lo UP, the netns has no non-loopback interface, so
    // routing for any non-127.0.0.0/8 destination fails. ENETUNREACH is
    // the expected kernel response.
    let mut spec = launchable("/tmp");
    spec.net = NetMode::Loopback;
    spec.syscall_allow = SyscallProfile::Build;
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"(exec 3<>/dev/tcp/8.8.8.8/53) 2>&1; true"#);
    let o = spawn_command(spec, cmd).unwrap();
    let s = String::from_utf8_lossy(&o.stderr) + String::from_utf8_lossy(&o.stdout);
    assert!(
        s.contains("Network is unreachable") || s.contains("No route"),
        "expected external host unreachable, got: {s:?}",
    );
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
    spec.syscall_allow = SyscallProfile::Build;
    spec.fs_allow.push(FsRule::new("/proc", FsAccess::RO));
    spec.env.push(("PARENT_NET_NS".into(), parent_link));
    let cmd = Command::new("/bin/sh").arg("-c").arg(
        r#"child=$(/usr/bin/readlink /proc/self/ns/net); [ "$child" != "$PARENT_NET_NS" ]"#,
    );
    let o = spawn_command(spec, cmd).unwrap();
    assert!(o.success(), "child net ns matched parent: {o:?}");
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
    spec.syscall_allow = SyscallProfile::Build;
    spec.fs_allow.push(FsRule::new("/proc", FsAccess::RO));
    let cmd = Command::new("/bin/sh").arg("-c").arg(
        r#"lines=$(/usr/bin/wc -l < /proc/net/route); [ "$lines" = "0" ]"#,
    );
    let o = spawn_command(spec, cmd).unwrap();
    assert!(
        o.success(),
        "/proc/net/route was not the empty table of a fresh netns: {o:?}"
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
    let o = spawn_command(spec, cmd).unwrap();
    assert!(o.success(), "env leaked into sandbox: {o:?}");
}

#[test]
fn captures_stdout_bytes_verbatim() {
    skip_unless_userns!();
    let spec = launchable("/tmp");
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("printf 'hello stdout\\n'");
    let o = spawn_command(spec, cmd).unwrap();
    assert!(o.success(), "shell exited non-zero: {o:?}");
    assert_eq!(o.stdout, b"hello stdout\n");
    assert!(o.stderr.is_empty(), "unexpected stderr: {:?}", o.stderr);
}

#[test]
fn captures_stderr_bytes_verbatim() {
    skip_unless_userns!();
    let spec = launchable("/tmp");
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("printf 'oops\\n' 1>&2");
    let o = spawn_command(spec, cmd).unwrap();
    assert!(o.success(), "shell exited non-zero: {o:?}");
    assert!(o.stdout.is_empty(), "unexpected stdout: {:?}", o.stdout);
    assert_eq!(o.stderr, b"oops\n");
}

#[test]
fn stdout_and_stderr_are_separated() {
    skip_unless_userns!();
    let spec = launchable("/tmp");
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("printf 'O\\n'; printf 'E\\n' 1>&2");
    let o = spawn_command(spec, cmd).unwrap();
    assert_eq!(o.stdout, b"O\n");
    assert_eq!(o.stderr, b"E\n");
}

#[test]
fn no_output_yields_empty_vecs() {
    skip_unless_userns!();
    let spec = launchable("/tmp");
    let o = spawn_command(spec, Command::new("/bin/true")).unwrap();
    assert!(o.stdout.is_empty());
    assert!(o.stderr.is_empty());
}

#[test]
fn large_stdout_does_not_deadlock_against_pipe_buffer() {
    // Linux pipe buffer is ~64 KiB. If we only read at the end the child
    // would block on write. Ask for more than 256 KiB and confirm the
    // full byte count comes back.
    skip_unless_userns!();
    let mut spec = launchable("/tmp");
    spec.timeout = Duration::from_secs(30);
    spec.syscall_allow = SyscallProfile::Build;
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("/usr/bin/yes . | /usr/bin/head -c 300000");
    let o = spawn_command(spec, cmd).unwrap();
    assert!(o.success(), "shell pipeline failed: {o:?}");
    assert_eq!(o.stdout.len(), 300_000);
    assert!(o.stderr.is_empty());
}

#[test]
fn timed_out_child_still_yields_pre_kill_output() {
    // A child that emits a banner and then sleeps past the timeout: we
    // SIGKILL it, but the bytes it already wrote to its stdout pipe are
    // still in the pipe buffer. Confirm they survive into Output.stdout.
    skip_unless_userns!();
    let mut spec = launchable("/tmp");
    spec.timeout = Duration::from_millis(300);
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("printf 'banner\\n'; sleep 5");
    let o = spawn_command(spec, cmd).unwrap();
    assert!(o.status.timed_out, "expected timed_out: {o:?}");
    assert_eq!(o.stdout, b"banner\n");
}
