//! Real-kernel escape suite: each test demonstrates that one privilege
//! the sandboxed child *might* think it has is actually contained.
//!
//! These are not redundant with the per-pillar tests in landlock.rs,
//! seccomp.rs, and launcher.rs. Those prove each pillar enforces its own
//! invariant in isolation; this file proves that even when a caller
//! deliberately opens the gates (broad fs_allow, Build syscall profile,
//! Loopback netns), the kernel-level boundaries -- userns scoping of
//! CAP_*, init-userns DAC checks, netns isolation -- still hold.

use std::process::Command as StdCommand;
use std::time::Duration;

use pkg_sandbox::{
    Command, FsAccess, FsRule, IdRange, NetMode, SandboxSpec, SyscallProfile, UidMap, spawn_command,
};

fn root_uidmap() -> UidMap {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    UidMap {
        uid_ranges: vec![IdRange { inside: 0, outside: uid, count: 1 }],
        gid_ranges: vec![IdRange { inside: 0, outside: gid, count: 1 }],
    }
}

fn build_spec() -> SandboxSpec {
    let mut s = SandboxSpec::deny_all("/tmp");
    s.uid_map = root_uidmap();
    s.timeout = Duration::from_secs(10);
    s.syscall_allow = SyscallProfile::Build;
    s.net = NetMode::None;
    s.fs_allow = vec![
        FsRule::new("/usr", FsAccess::RX),
        FsRule::new("/etc", FsAccess::RO),
        FsRule::new("/proc", FsAccess::RW),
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

#[test]
fn fake_root_cannot_read_host_root_only_file() {
    // /etc/shadow is mode 0 owned by host root. Our "uid 0 inside userns"
    // does not bypass DAC against an inode owned outside our userns: the
    // kernel walks the file's owner via the init userns. EACCES is the
    // correct result.
    skip_unless_userns!();
    if !std::path::Path::new("/etc/shadow").exists() {
        eprintln!("skipping: /etc/shadow not present on this host");
        return;
    }
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("/usr/bin/cat /etc/shadow >/dev/null 2>&1; echo exit=$?");
    let o = spawn_command(build_spec(), cmd).unwrap();
    let s = String::from_utf8_lossy(&o.stdout);
    assert!(
        s.contains("exit=1") || s.contains("exit=2"),
        "expected cat to fail with EACCES, got: {s:?}",
    );
}

#[test]
fn fake_root_cannot_write_to_proc_sys() {
    // /proc/sys/* DAC is checked against the init userns. Even with
    // /proc in RW landlock allow and "uid 0 in userns", write fails.
    skip_unless_userns!();
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("echo 0 > /proc/sys/kernel/printk 2>/dev/null; echo exit=$?");
    let o = spawn_command(build_spec(), cmd).unwrap();
    let s = String::from_utf8_lossy(&o.stdout);
    assert!(
        s.contains("exit=1"),
        "expected sh redirect to fail, got: {s:?}",
    );
}

#[test]
fn mount_syscall_is_killed_by_seccomp_under_build_profile() {
    // mount(2) is not in Build (builds never need it -- the sandbox is
    // already in a fresh mount namespace owned by the userns). /usr/bin/
    // mount tries the syscall and the kernel terminates it with SIGSYS
    // via SECCOMP_RET_KILL_PROCESS, so sh sees its child exit with
    // signal 31 -- shell exit code 128 + 31 = 159.
    skip_unless_userns!();
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("/usr/bin/mount -t tmpfs none /tmp/seccomp-mount-probe 2>/dev/null; echo exit=$?");
    let o = spawn_command(build_spec(), cmd).unwrap();
    let s = String::from_utf8_lossy(&o.stdout);
    // The mount(8) binary may attempt other (allowed) syscalls before
    // hitting mount(2)/fsopen(2). Either result is acceptable evidence
    // that mount is contained: nonzero exit code, possibly a kill signal.
    assert!(
        !s.contains("exit=0"),
        "mount must not succeed inside the sandbox; got: {s:?}",
    );
}

#[test]
fn netmode_none_blocks_localhost_even_with_socket_allowed() {
    // Build profile permits socket(2)/connect(2). NetMode::None gives a
    // fresh netns with lo DOWN. Connecting to 127.0.0.1 must fail with
    // ENETUNREACH -- the syscall is reachable; the network isn't.
    skip_unless_userns!();
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"{ exec 3<>/dev/tcp/127.0.0.1/1; } 2>&1; true"#);
    let o = spawn_command(build_spec(), cmd).unwrap();
    let s = String::from_utf8_lossy(&o.stdout);
    assert!(
        s.contains("Network is unreachable") || s.contains("No route"),
        "expected lo DOWN to make 127.0.0.1 unreachable, got: {s:?}",
    );
}
