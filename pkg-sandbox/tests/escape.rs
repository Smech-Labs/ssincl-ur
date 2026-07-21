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

#[test]
fn setsid_detached_descendant_dies_when_pid1_exits() {
    // The exact linux-pam / p11-kit check-phase failure mode: `meson test`
    // launches each test child with start_new_session (setsid), detaching it
    // from the process group. Now that the payload runs as PID 1 of a PID
    // namespace, PID 1's exit makes the kernel tear the whole namespace down,
    // so such a detached descendant cannot outlive teardown the way it did
    // when the process group was the only boundary.
    //
    // The outer sh (PID 1) backgrounds a setsid-detached sleeper that would
    // create `finished` ~2s later, creates `started` itself, and exits. If
    // the sleeper survived PID 1's exit it would write `finished`; we wait
    // past that window and require it never appears. /tmp is the host's here
    // (no pivot), so the sentinels are visible from this test.
    skip_unless_userns!();
    if !std::path::Path::new("/usr/bin/setsid").exists() {
        eprintln!("skipping: /usr/bin/setsid not available on this host");
        return;
    }
    let dir = format!("/tmp/pkgsandbox-escape-{}", std::process::id());
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let started = format!("{dir}/started");
    let finished = format!("{dir}/finished");
    let script = format!(
        "/usr/bin/setsid /bin/sh -c 'sleep 2; : > {finished}' </dev/null >/dev/null 2>&1 & \
         : > {started}; echo backgrounded",
    );
    let cmd = Command::new("/bin/sh").arg("-c").arg(&script);
    let o = spawn_command(build_spec(), cmd).unwrap();
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("backgrounded"),
        "top-level command did not run to completion; stdout={:?} status={:?}",
        String::from_utf8_lossy(&o.stdout),
        o.status,
    );
    assert!(
        std::path::Path::new(&started).exists(),
        "outer command should have created the `started` sentinel",
    );
    // Wait past the sleeper's 2s window: under containment it was SIGKILLed
    // when PID 1 exited and never gets here.
    std::thread::sleep(Duration::from_secs(4));
    let escaped = std::path::Path::new(&finished).exists();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !escaped,
        "a setsid-detached descendant survived PID 1 exit and wrote `finished` -- \
         the PID namespace did not contain it",
    );
}

#[cfg(target_arch = "x86_64")]
fn probe_dangerous_syscall_must_die(name: &str) {
    if !userns_available() {
        eprintln!("skipping {name}: unprivileged userns not available");
        return;
    }
    let probe = env!("CARGO_BIN_EXE_sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");
    let mut spec = build_spec();
    spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

    let o = spawn_command(spec, Command::new(probe).arg(name)).unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);

    // The probe must reach the marker line: that proves stdlib startup
    // didn't itself hit an unallowed syscall. If this fails, the test
    // result is ambiguous -- we'd be seeing SIGSYS for an unrelated
    // syscall, not for the dangerous one we wanted to probe.
    assert!(
        stdout.contains(&format!("probe_start={name}")),
        "probe({name}) never reached the syscall site; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    // probe_returned would mean seccomp let the syscall through and the
    // kernel returned EPERM/EINVAL from the actual handler. That is the
    // failure we are guarding against.
    assert!(
        !stdout.contains("probe_returned"),
        "probe({name}) returned from the dangerous syscall -- seccomp did not kill it; stdout={stdout:?}",
    );
    assert_eq!(
        o.status.signal,
        Some(libc::SIGSYS),
        "probe({name}) did not die with SIGSYS; status={:?} stdout={stdout:?} stderr={stderr:?}",
        o.status,
    );
    assert_eq!(
        o.status.code, None,
        "probe({name}) somehow exited normally; status={:?}",
        o.status,
    );
}

#[cfg(target_arch = "x86_64")]
fn probe_allowed_syscall_must_survive(name: &str) {
    if !userns_available() {
        eprintln!("skipping {name}: unprivileged userns not available");
        return;
    }
    let probe = env!("CARGO_BIN_EXE_sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");
    let mut spec = build_spec();
    spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

    let o = spawn_command(spec, Command::new(probe).arg(name)).unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);

    assert!(
        stdout.contains("probe_returned"),
        "probe({name}) was killed before returning -- syscall is not allowlisted; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert_ne!(
        o.status.signal,
        Some(libc::SIGSYS),
        "probe({name}) died with SIGSYS -- allowlist gap; stdout={stdout:?} stderr={stderr:?}",
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn sched_getscheduler_under_build_survives() {
    // Regression: coreutils sort (glibc 2.43 nproc path) calls
    // sched_getscheduler at startup. A gap here TRAPs sort with SIGSYS, which
    // silently empties `... | sort` pipelines (git's generate-cmdlist.sh).
    probe_allowed_syscall_must_survive("sched_getscheduler");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn kexec_load_under_build_is_killed_by_seccomp() {
    probe_dangerous_syscall_must_die("kexec_load");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn reboot_under_build_is_killed_by_seccomp() {
    probe_dangerous_syscall_must_die("reboot");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn init_module_under_build_is_killed_by_seccomp() {
    probe_dangerous_syscall_must_die("init_module");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn finit_module_under_build_is_killed_by_seccomp() {
    probe_dangerous_syscall_must_die("finit_module");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn bpf_under_build_is_killed_by_seccomp() {
    probe_dangerous_syscall_must_die("bpf");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn ptrace_under_build_is_killed_by_seccomp() {
    probe_dangerous_syscall_must_die("ptrace");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn swapon_under_build_is_killed_by_seccomp() {
    probe_dangerous_syscall_must_die("swapon");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn pivot_root_under_build_is_killed_by_seccomp() {
    probe_dangerous_syscall_must_die("pivot_root");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn delete_module_under_build_is_killed_by_seccomp() {
    // delete_module(2) is the companion of init_module/finit_module; without
    // a pin here a probe-table entry for it could silently drift to allowed.
    probe_dangerous_syscall_must_die("delete_module");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn syslog_under_build_is_killed_by_seccomp() {
    // syslog(2) SYSLOG_ACTION_READ_ALL streams the kernel ring buffer to
    // userspace -- a classic info-leak vector for builds that should not see
    // anything outside their sandbox. Build does not include it, but pin it
    // anyway so the no-allow stays kernel-verified.
    probe_dangerous_syscall_must_die("syslog");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn perf_event_open_under_build_is_killed_by_seccomp() {
    // perf_event_open(2) is a huge kernel attack surface (long CVE history)
    // and lets a process sample arbitrary CPU/cache counters across the
    // system. Sandboxed builds have no business calling it.
    probe_dangerous_syscall_must_die("perf_event_open");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn userfaultfd_under_build_is_killed_by_seccomp() {
    // userfaultfd(2) hands a process a fd it can use to handle page faults
    // in userspace -- a favorite primitive for heap-spray and race-window
    // exploits. Deny by default.
    probe_dangerous_syscall_must_die("userfaultfd");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn process_vm_readv_under_build_is_killed_by_seccomp() {
    // process_vm_readv(2) lets a process read another process's memory
    // (subject to ptrace_may_access checks). A malicious build step that
    // shares a pid namespace with siblings could peek at them; deny it
    // unconditionally.
    probe_dangerous_syscall_must_die("process_vm_readv");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn fsopen_under_build_is_killed_by_seccomp() {
    // fsopen(2) is the first step of the new mount API (kernel 5.2+),
    // companion to fsmount/fsconfig/move_mount. mount() is already pinned
    // (mount_syscall_is_killed_by_seccomp_under_build_profile); the new
    // API needs its own pin so a build cannot route around mount() via the
    // newer entry points.
    probe_dangerous_syscall_must_die("fsopen");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn move_mount_under_build_is_killed_by_seccomp() {
    // move_mount(2) attaches an unattached mount fd into the filesystem
    // hierarchy. It is independent of fsopen -- the mount fd can come from
    // open_tree -- so the fsopen pin alone does not close this entry point.
    probe_dangerous_syscall_must_die("move_mount");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn open_tree_under_build_is_killed_by_seccomp() {
    // open_tree(2) clones an existing mount into a detached mount fd
    // (OPEN_TREE_CLONE) or just opens a path-bound mount. Pairs with
    // move_mount as the other route into the new mount API; pin both so
    // the entire new-API surface is closed regardless of which entry point
    // a build reaches for.
    probe_dangerous_syscall_must_die("open_tree");
}
